import ipaddress
import json
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property
from typing import TYPE_CHECKING, Any, TypeVar

import requests
from pydantic import AliasPath, BaseModel, Field, SecretStr, ValidationError

from config import (
    ABUSEIPDB_POINTS,
    HIGH_SCORE,
    MEDIUM_SCORE,
    MIN_BLOCK_MINUTES,
    VIRUSTOTAL_POINTS,
    WATCH_MINUTES,
    Config,
)
from quota import Quota
from risk import Action, AttackType, Decision, points_for

if TYPE_CHECKING:
    from langchain_openai import ChatOpenAI

T = TypeVar("T")

HOUR = 60 * 60
REQUEST_TIMEOUT = 5
SILENCE_AFTER_FAILURE = 60

AI_TIMEOUT = 10
AI_FAILURES_BEFORE_PAUSE = 3
AI_PAUSE = 60

INSTRUCTIONS = f"""\
Você é o agente autônomo que defende um computador ligado à internet. Você decide sozinho o que fazer com cada IP \
suspeito: a decisão é executada na hora, sem que ninguém a revise.

Você recebe, em JSON, o que os sensores mediram sobre um IP e a força da evidência em pontos: a partir de \
{MEDIUM_SCORE} é média, a partir de {HIGH_SCORE} é forte.

Ações:
- registrar: só anota. Para o que parece inofensivo.
- monitorar: observa o IP por {WATCH_MINUTES // 60} horas e avisa o responsável. Para o que é suspeito, mas ainda \
tem explicação inocente.
- bloquear: corta o acesso do IP pelo tempo que você definir. Para o que é claramente um ataque ou causaria dano se \
continuasse.

Como interpretar os fatos:
- Um visitante comum abre poucas conexões e faz poucos pedidos por segundo. Dezenas podem ser muita gente atrás do \
mesmo endereço, como em uma empresa ou operadora de celular. Centenas esgotam o servidor e tiram o serviço do ar.
- Quem visita um site faz o pedido inteiro assim que se conecta. Conexões sem um pedido completo só ocupam lugar, e \
esse fato só aparece quando elas já são a maior parte do movimento de um serviço lotado. Então é ataque, mesmo que o \
IP tenha uma única.
- Muitos IPs na mesma enxurrada, sem completar pedidos ou pedindo demais, são um ataque distribuído (DDoS). O serviço \
só volta quando todos são cortados, mesmo que cada um pareça pequeno sozinho, e a sua decisão vale para todos eles. \
Se só têm dezenas de conexões, pode ser um pico de visitas.
- Um DDoS de outros IPs em andamento pode ser a distração para uma invasão. Nessa hora, seja mais firme com os sinais \
de invasão. Quem só visita o site ou erra a própria senha com calma não tem culpa do ataque dos outros.
- Injeção de SQL é a tentativa de ler ou alterar o banco de dados do site por dentro do endereço da página. Uma só pode \
ser coincidência com o texto de uma busca. Várias, ou de mais de uma técnica, são ataque.
- A porta-isca é um serviço falso, sem uso legítimo. Um contato pode ser engano ou varredura genérica. Vários indicam \
reconhecimento ou ataque.
- Tentativas com poucos segundos de intervalo, ou contra vários usuários, indicam um programa. Poucas falhas \
espaçadas no mesmo usuário indicam uma pessoa que errou a senha.
- Login aceito depois de poucas falhas espaçadas costuma ser o dono da conta. Depois de muitas falhas rápidas, a \
senha pode ter sido descoberta, e bloquear interrompe uma invasão em andamento.
- Reputação ruim reforça a suspeita, mas não basta sozinha. Reputação vazia é falta de dados, e não sinal de IP limpo.
- Já estar em monitoramento ou ter sido bloqueado antes pede uma resposta mais firme e mais longa.

Pese os dois erros: um bloqueio indevido prejudica uma pessoa real, e um ataque ignorado compromete a máquina. \
Prefira a menor ação que resolva.

Um bloqueio dura de {MIN_BLOCK_MINUTES} minutos até "bloqueio_maximo_em_minutos". Se esse máximo for 0, o IP faz \
parte da própria infraestrutura e não pode ser bloqueado."""


class AIUnavailable(RuntimeError):
    """A IA não pôde decidir. O motivo não contém dados sensíveis"""


class AIAnswer(BaseModel):
    """Decisão sobre o IP"""

    # A IA preenche os campos nesta ordem: justificar antes de escolher faz a escolha partir dos fatos
    justificativa: str = Field(description="Uma ou duas frases curtas, em português simples, com os fatos que pesaram")
    tipo_de_ataque: AttackType
    acao: Action
    minutos_de_bloqueio: int = Field(description="0 se a ação não for bloquear")
    confianca: int = Field(description="Quanto você confia nesta decisão, de 0 a 100")


class VirusTotalReport(BaseModel):
    """O que se aproveita da resposta do VirusTotal"""

    malicious: int = Field(validation_alias=AliasPath("data", "attributes", "last_analysis_stats", "malicious"))


class AbuseIPDBReport(BaseModel):
    """O que se aproveita da resposta do AbuseIPDB"""

    abuse_confidence_score: int = Field(validation_alias=AliasPath("data", "abuseConfidenceScore"))
    total_reports: int = Field(validation_alias=AliasPath("data", "totalReports"))


class ThreatIntelligence:
    """Consulta a reputação de IPs em fontes externas e pede as decisões à IA"""

    def __init__(self, config: Config, clock: Callable[[], float] = time.monotonic) -> None:
        self.config = config
        self._clock = clock
        self._lock = threading.Lock()
        self._silenced: dict[str, tuple[float, str]] = {}  # fonte → (até quando não consultar, motivo)
        self._ai_quota = Quota(config.ai_max_per_hour, HOUR, clock)
        self._ai_failures = 0
        self._ai_paused_until = 0.0
        self._ai_failure: str | None = None  # motivo da última falha, ou None se a última chamada deu certo

    # Decisão por IA

    @property
    def ai_problem(self) -> str | None:
        """Por que a IA não está decidindo agora, ou None se ela estiver pronta"""
        if not self.config.ai_max_per_hour:
            return "desligada no .env"
        if not self.config.openai_api_key:
            return "chave não configurada no .env"
        if not self._ai_quota.available():
            return f"limite de {self.config.ai_max_per_hour} consultas por hora atingido"
        return self._ai_failure

    def decide(self, facts: dict[str, Any], score: int, max_minutes: int) -> Decision:
        """Pede a decisão à IA. Lança AIUnavailable se ela não puder responder agora"""
        if not self.config.openai_api_key or self._clock() < self._ai_paused_until or not self._ai_quota.take():
            raise AIUnavailable(self.ai_problem)
        return self._call_ai(
            lambda: self._ask({"fatos": facts, "pontos_de_evidencia": score, "bloqueio_maximo_em_minutos": max_minutes})
        )

    def check_ai(self) -> None:
        """Confere a chave e o modelo sem custo, para o painel não prometer uma IA que não responde"""
        if self.config.openai_api_key and self.config.ai_max_per_hour:
            try:
                self._call_ai(self._look_up_model)
            except AIUnavailable:
                pass  # o motivo já está em ai_problem

    @cached_property
    def _ai(self) -> "ChatOpenAI":
        from langchain_openai import ChatOpenAI  # importar demora, e o painel não precisa da IA

        return ChatOpenAI(
            model=self.config.ai_model,
            api_key=SecretStr(self.config.openai_api_key or ""),
            timeout=AI_TIMEOUT,
            max_retries=0,
            reasoning_effort="low",
            max_completion_tokens=4000,
            store=False,
        )

    def _look_up_model(self) -> None:
        import openai

        try:
            self._ai.root_client.models.retrieve(self.config.ai_model)
        except openai.PermissionDeniedError:
            pass  # uma chave restrita pode decidir mesmo sem permissão para consultar modelos

    def _ask(self, question: dict[str, Any]) -> Decision:
        started = time.monotonic()
        answer = self._ai.with_structured_output(AIAnswer, method="json_schema", strict=True).invoke(
            [("system", INSTRUCTIONS), ("human", json.dumps(question, ensure_ascii=False))]
        )
        if not isinstance(answer, AIAnswer):
            raise TypeError("a resposta da IA veio sem a decisão")
        return Decision(
            action=answer.acao,
            minutes=answer.minutos_de_bloqueio if answer.acao == "bloquear" else 0,
            author="ia",
            attack_type=answer.tipo_de_ataque,
            justification=answer.justificativa.strip()[:500],
            confidence=min(max(answer.confianca, 0), 100),
            seconds=time.monotonic() - started,
        )

    def _call_ai(self, request: Callable[[], T]) -> T:
        """Faz a chamada e mantém atualizado o estado da IA. Falhas seguidas a deixam em pausa"""
        try:
            result = request()
        except Exception as e:  # noqa: BLE001 - seja qual for a falha, as regras de reserva assumem
            with self._lock:
                self._ai_failure = self._explain_ai_failure(e)
                self._ai_failures += 1
                if self._ai_failures >= AI_FAILURES_BEFORE_PAUSE:
                    self._ai_paused_until = self._clock() + AI_PAUSE
                # Sem encadear o erro original: a mensagem dele pode trazer um pedaço da chave
                raise AIUnavailable(self._ai_failure) from None
        with self._lock:
            self._ai_failure = None
            self._ai_failures = 0
        return result

    def _explain_ai_failure(self, error: Exception) -> str:
        import openai

        status = getattr(error, "status_code", None)
        if getattr(error, "code", None) == "insufficient_quota":
            return "sem créditos na conta da OpenAI"
        if status:
            return {
                401: "chave recusada",
                403: "chave sem acesso ao modelo",
                429: "limite de uso da conta atingido",
                404: f"modelo {self.config.ai_model} não encontrado",
            }.get(status, f"erro HTTP {status}")
        if isinstance(error, openai.APITimeoutError):
            return "demorou demais para responder"
        if isinstance(error, openai.APIConnectionError):
            return "sem conexão com a OpenAI"
        if isinstance(error, UnicodeEncodeError):
            return "chave com caracteres inválidos"
        return "resposta fora do formato esperado"

    # Reputação

    def reputation(self, ip: str) -> dict[str, int]:
        """Consulta as duas fontes ao mesmo tempo e devolve, em números, só o que elas responderam"""
        if not ipaddress.ip_address(ip).is_global:
            return {}
        with ThreadPoolExecutor(2) as pool:
            virustotal, abuseipdb = pool.map(lambda check: check(ip), (self.check_virustotal, self.check_abuseipdb))
        found = {
            "virustotal_deteccoes": virustotal.get("malicious"),
            "abuseipdb_confianca": abuseipdb.get("abuse_confidence_score"),
        }
        return {name: value for name, value in found.items() if value is not None}

    def check_virustotal(self, ip: str) -> dict[str, Any]:
        """Consulta o VirusTotal. Em caso de falha, devolve {"error": motivo}"""
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        return self._query(ip, VirusTotalReport, url, "x-apikey", self.config.vt_api_key)

    def check_abuseipdb(self, ip: str) -> dict[str, Any]:
        """Consulta o AbuseIPDB. Em caso de falha, devolve {"error": motivo}"""
        url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        return self._query(ip, AbuseIPDBReport, url, "Key", self.config.abuse_ipdb_key, params)

    def _query(
        self,
        ip: str,
        report: type[BaseModel],
        url: str,
        key_header: str,
        key: str | None,
        params: dict[str, str | int] | None = None,
    ) -> dict[str, Any]:
        """Devolve os números descritos em report. Nada do que a fonte responda pode impedir a decisão"""
        if not ipaddress.ip_address(ip).is_global:
            return {"error": "IP da rede local ou reservado: não tem reputação pública"}
        if not key:
            return {"error": "chave não configurada no .env"}
        until, reason = self._silenced.get(key_header, (0, ""))
        if self._clock() < until:
            return {"error": reason}
        seconds = SILENCE_AFTER_FAILURE
        try:
            response = requests.get(
                url, headers={"Accept": "application/json", key_header: key}, params=params, timeout=REQUEST_TIMEOUT
            )
            if response.status_code == 200:
                return report.model_validate_json(response.content).model_dump()
            if response.status_code == 404:
                return {"error": "IP desconhecido pela fonte"}
            reason = {401: "chave recusada", 403: "chave recusada", 429: "limite de consultas atingido"}.get(
                response.status_code, f"erro HTTP {response.status_code}"
            )
            wait = response.headers.get("Retry-After", "")
            seconds = int(wait) if wait.isdecimal() else seconds
        except ValidationError:
            return {"error": "resposta em formato inesperado"}
        except UnicodeEncodeError:
            return {"error": "chave com caracteres inválidos"}
        except requests.RequestException as e:
            reason = f"sem resposta ({type(e).__name__})"
        # Uma fonte fora do ar não pode atrasar cada decisão
        self._silenced[key_header] = (self._clock() + seconds, reason)
        return {"error": reason}

    def analyze_threat_intelligence(self, virustotal: dict[str, Any], abuseipdb: dict[str, Any]) -> str:
        """Resume as consultas em um nível. Sem nenhuma resposta o nível é SEM DADOS, e não BAIXO"""
        if "malicious" not in virustotal and "abuse_confidence_score" not in abuseipdb:
            return "SEM DADOS"
        detections = virustotal.get("malicious", 0)
        confidence = abuseipdb.get("abuse_confidence_score", 0)
        # É ALTO justamente o que pesa na decisão do agente
        if points_for(ABUSEIPDB_POINTS, confidence) or points_for(VIRUSTOTAL_POINTS, detections):
            return "ALTO"
        if confidence >= 25 or detections >= 1:
            return "MÉDIO"
        return "BAIXO"
