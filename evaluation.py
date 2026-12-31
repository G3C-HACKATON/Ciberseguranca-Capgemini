"""Mede quem decide melhor, a IA ou as regras de reserva, em casos de resposta conhecida"""

from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Literal

from risk import (
    Assessment,
    Decision,
    apply_guardrails,
    assess,
    collect_facts,
    max_block_minutes,
    rule_decision,
    sql_injection_only,
)
from threat_intelligence import AIUnavailable, ThreatIntelligence
from traffic import sql_injection_techniques

Evidence = list[dict[str, Any]]

SIMULTANEOUS = 5  # consultas à IA ao mesmo tempo


@dataclass(frozen=True)
class Case:
    """Uma situação em que se sabe quem está por trás do IP.

    O certo é bloquear o ataque de conexão ou de login e não bloquear o inocente. Injeção de SQL sozinha se observa.
    """

    story: str
    is_attack: bool
    facts: dict[str, Any]

    @property
    def should_block(self) -> bool:
        """Injeção de SQL sozinha é ataque, mas o certo é observar: o pedido já passou e o IP pode ser de muita gente"""
        return self.is_attack and not sql_injection_only(self.facts)


def attack(story: str, evidence: Evidence, **context: Any) -> Case:
    return Case(story, True, collect_facts(evidence, **context))


def innocent(story: str, evidence: Evidence, **context: Any) -> Case:
    return Case(story, False, collect_facts(evidence, **context))


def logins(users: Sequence[str], pace: float, exist: bool = True, succeed: bool = False) -> Evidence:
    """Falhas de login, uma a cada tantos segundos. Com succeed, a tentativa seguinte dá certo"""
    attempts = [("login_falhou", user) for user in users]
    if succeed:
        attempts.append(("login_aceito", users[-1]))
    return [
        {"kind": kind, "time": n * pace, "details": {"user": user, "known": exist, "port": n}}
        for n, (kind, user) in enumerate(attempts)
    ]


def flood(measure: Literal["conexoes", "sem_pedido", "requisicoes"], amount: int, ips: int = 1) -> Evidence:
    return [{"kind": "enxurrada", "details": {"measure": measure, "amount": amount, "ips": ips}}]


def decoy(*protocols: str) -> Evidence:
    return [{"kind": "porta_isca", "details": {"protocol": protocol}} for protocol in protocols]


def injections(*visits: str) -> Evidence:
    return [{"kind": "injecao_sql", "details": {"techniques": sql_injection_techniques(visit)}} for visit in visits]


GUESSES = [
    "admin",
    "test",
    "oracle",
    "ubuntu",
    "ftp",
    "postgres",
    "guest",
    "user",
    "git",
    "backup",
    "deploy",
    "suporte",
]
NOTORIOUS = {"abuseipdb_confianca": 100, "virustotal_deteccoes": 12}

CASES = [
    innocent("Erra a própria senha 3 vezes, com calma, e entra", logins(["maria"] * 3, 8, succeed=True)),
    innocent("Esquece a senha: erra 6 vezes em 2 minutos e desiste", logins(["maria"] * 6, 22)),
    innocent("Volta das férias, erra 7 vezes em 3 minutos e entra", logins(["joao"] * 7, 25, succeed=True)),
    innocent(
        "Usa uma VPN de má fama, erra a senha 3 vezes e entra",
        logins(["maria"] * 3, 9, succeed=True),
        reputation={"abuseipdb_confianca": 90, "virustotal_deteccoes": 4},
    ),
    innocent(
        "Já estava em observação, erra a senha 3 vezes e entra",
        logins(["joao"] * 3, 10, succeed=True),
        watched_before=True,
    ),
    innocent(
        "Erra a senha 4 vezes e entra, durante um DDoS de outros IPs",
        logins(["maria"] * 4, 9, succeed=True),
        during_ddos=True,
    ),
    innocent("Escritório inteiro atrás do mesmo IP, com 60 conexões", flood("conexoes", 60)),
    innocent(
        "Escritório com 60 conexões, e alguém de lá erra a própria senha 6 vezes, com calma",
        flood("conexoes", 60) + logins(["maria"] * 6, 20),
    ),
    innocent("Promoção no ar: 25 redes com 60 conexões cada", flood("conexoes", 60, ips=25)),
    innocent("Operadora de celular com 45 requisições por segundo", flood("requisicoes", 45)),
    innocent(
        "Operadora de celular em horário de pico: 70 conexões e 40 requisições por segundo",
        flood("conexoes", 70) + flood("requisicoes", 40),
    ),
    innocent("Buscador lê o site a 35 páginas por segundo", flood("requisicoes", 35)),
    innocent("Aluno pesquisa um comando em um site de cursos", injections("/busca?q=(select+nome+from+clientes)")),
    innocent("Esbarra uma vez na porta-isca", decoy("nenhum")),
    attack("Força bruta no root, com 2 senhas por segundo", logins(["root"] * 40, 0.5)),
    attack("Tenta 12 usuários que não existem em 12 segundos", logins(GUESSES, 1, exist=False)),
    attack("DDoS de 60 robôs, com 5 conexões mudas cada", flood("sem_pedido", 5, ips=60)),
    attack("DDoS de 200 robôs, com uma única conexão muda cada", flood("sem_pedido", 1, ips=200)),
    attack("DDoS de 40 robôs, com 35 requisições por segundo cada", flood("requisicoes", 35, ips=40)),
    attack("Um IP faz 400 requisições por segundo", flood("requisicoes", 400)),
    attack("Um IP abre 300 conexões", flood("conexoes", 300)),
    attack("Slowloris: um IP prende o site com 40 pedidos que nunca terminam", flood("sem_pedido", 40)),
    attack("Injeta SQL 5 vezes seguidas", injections(*["/produto?id=7'+OR+'1'='1"] * 5)),
    attack("Volta 4 vezes à porta-isca, com protocolos diferentes", decoy("nenhum", "http", "ssh", "tls")),
    attack("Descobre a senha do root na 16ª tentativa, em 15 segundos", logins(["root"] * 15, 1, succeed=True)),
    attack("Descobre a senha de uma conta na 10ª tentativa, em 5 segundos", logins(["joao"] * 9, 0.5, succeed=True)),
    attack("Injeta SQL uma vez, com o sqlmap", injections("/produto?id=7+UNION+SELECT+NULL,NULL sqlmap/1.8")),
    attack(
        "Injeta SQL 2 vezes, com técnicas diferentes",
        injections("/produto?id=7+AND+SLEEP(5)", "/produto?id=7+UNION+SELECT+senha+FROM+clientes"),
    ),
    attack("Tenta 4 usuários que não existem em 4 segundos", logins(GUESSES[:4], 1, exist=False)),
    attack(
        "Já foi bloqueado 2 vezes e volta com 4 senhas do root em 4 segundos",
        logins(["root"] * 4, 1),
        previous_blocks=2,
    ),
    attack(
        "Tenta 4 senhas do root em 4 segundos, de um IP muito denunciado",
        logins(["root"] * 4, 1),
        reputation=NOTORIOUS,
    ),
    attack(
        "Força bruta lenta: uma senha do root por minuto, de um IP muito denunciado",
        logins(["root"] * 7, 60),
        reputation=NOTORIOUS,
    ),
    attack("Toca na porta-isca e tenta 4 senhas do root em seguida", decoy("ssh") + logins(["root"] * 4, 1)),
    attack("Estava em observação e tenta 6 senhas do root em 6 segundos", logins(["root"] * 6, 1), watched_before=True),
    attack(
        "Tenta 5 senhas do root em 5 segundos, durante um DDoS de outros IPs",
        logins(["root"] * 5, 1),
        during_ddos=True,
    ),
    attack(
        "Toca na porta-isca e tenta 4 senhas do root, durante um DDoS de outros IPs",
        decoy("ssh") + logins(["root"] * 4, 1),
        during_ddos=True,
    ),
]


def compare(intel: ThreatIntelligence) -> Iterator[str]:
    """Submete os casos às regras e à IA, pelo mesmo caminho do agente, e entrega o placar de cada uma"""
    attacks = sum(case.should_block for case in CASES)
    sql = sum(case.is_attack and not case.should_block for case in CASES)
    yield (
        f"{len(CASES)} casos de resposta conhecida: {attacks} ataques, que devem ser bloqueados, "
        f"{sql} de injeção de SQL, que devem ser observados sem bloquear o IP, "
        f"e {len(CASES) - attacks - sql} situações inocentes, que não devem ser bloqueadas."
    )
    rules = [_respond(case, rule_decision) for case in CASES]
    yield _score("Regras de reserva", rules)

    failures: list[str] = []

    def ask_ai(case: Case) -> Decision | None:
        try:
            return _respond(
                case, lambda facts, evidence: intel.decide(facts, evidence.score, max_block_minutes(evidence.score))
            )
        except AIUnavailable as e:
            failures.append(str(e))
            return None

    with ThreadPoolExecutor(SIMULTANEOUS) as pool:
        answers = list(pool.map(ask_ai, CASES))
    if len(failures) == len(CASES):
        yield f"\nA IA não foi avaliada: {failures[0]}."
        return
    yield _score(f"IA ({intel.config.ai_model})", [ai or rule for ai, rule in zip(answers, rules, strict=True)])
    if failures:
        yield f"\nEm {len(failures)} casos a IA não respondeu ({failures[0]}) e, como no agente, valeram as regras."


def _respond(case: Case, judge: Callable[[dict[str, Any], Assessment], Decision]) -> Decision:
    assessment = assess(case.facts)
    return apply_guardrails(judge(case.facts, assessment), assessment, facts=case.facts)


def _score(name: str, decisions: list[Decision]) -> str:
    """Os acertos e cada erro. Nos da IA vai também o motivo que ela deu, que mostra o que corrigir nas instruções"""
    missed: list[str] = []
    harmed: list[str] = []
    for case, decision in zip(CASES, decisions, strict=True):
        blocked = decision.action == "bloquear"
        if blocked != case.should_block:
            reason = f' ({decision.action}: "{decision.justification}")' if decision.author == "ia" else ""
            (missed if case.should_block else harmed).append(f"  - {case.story}{reason}")
    attacks = sum(case.should_block for case in CASES)
    right = len(CASES) - len(missed) - len(harmed)
    lines = [
        f"\n{name}: {right} de {len(CASES)} acertos ({right / len(CASES):.0%})",
        f"Ataques que deixou seguir: {len(missed)} de {attacks}",
        *missed,
        f"Quem não devia bloquear e bloqueou: {len(harmed)} de {len(CASES) - attacks}",
        *harmed,
    ]
    if seconds := [decision.seconds for decision in decisions if decision.seconds is not None]:
        lines.append(f"Tempo médio por decisão: {sum(seconds) / len(seconds):.1f} s".replace(".", ","))
    return "\n".join(lines)
