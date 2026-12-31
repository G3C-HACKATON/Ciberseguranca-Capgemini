"""Apuração dos fatos, medida da evidência e travas sobre cada decisão"""

from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any, Literal, get_args

from config import (
    ABUSEIPDB_POINTS,
    DECOY_CONTACT_POINTS,
    DISTRIBUTED_POINTS,
    DURING_DDOS_POINTS,
    EVIDENCE_WINDOW,
    HIGH_SCORE,
    IDLE_CONNECTION_POINTS,
    LOGIN_FAILURE_POINTS,
    MAX_BLOCK_MINUTES,
    MEDIUM_SCORE,
    MIN_BLOCK_MINUTES,
    OPEN_CONNECTION_POINTS,
    PREVIOUS_BLOCK_POINTS,
    REQUEST_POINTS,
    RULE_BLOCK_MINUTES,
    RULE_REPEAT_BLOCK_MINUTES,
    SQL_INJECTION_POINTS,
    UNKNOWN_USER_POINTS,
    VIRUSTOTAL_POINTS,
    WATCHED_BEFORE_POINTS,
)

# O que a IA e as regras podem escolher. Um valor fora destas listas é apontado pelo editor e recusado na resposta da IA
Action = Literal["registrar", "monitorar", "bloquear"]
AttackType = Literal[
    "negação de serviço",
    "injeção de SQL",
    "força bruta",
    "enumeração de usuários",
    "varredura",
    "conta comprometida",
    "erro de senha",
    "indeterminado",
]
ACTIONS: tuple[Action, ...] = get_args(Action)  # da mais branda para a mais firme
ATTACK_TYPES: tuple[AttackType, ...] = get_args(AttackType)

# Contas que ataques automáticos costumam tentar
COMMON_TARGETS = {
    "admin",
    "administrador",
    "administrator",
    "backup",
    "deploy",
    "ftp",
    "git",
    "guest",
    "mysql",
    "oracle",
    "pi",
    "postgres",
    "root",
    "support",
    "suporte",
    "test",
    "teste",
    "ubuntu",
    "user",
    "usuario",
    "www-data",
}

# A partir de quantas falhas um login aceito chama atenção
FAILURES_BEFORE_LOGIN = 3
# Pessoa que erra a senha costuma levar vários segundos entre uma tentativa e outra
SLOW_LOGIN_SECONDS = 8
FAST_LOGIN_SECONDS = 3
# Muitas falhas rápidas e depois um login: a senha foi descoberta, não digitada de novo
COMPROMISE_FAILURES = 8


@dataclass(frozen=True)
class Assessment:
    """Força da evidência contra um IP"""

    score: int
    reasons: list[str]


@dataclass(frozen=True)
class Decision:
    """O que fazer com um IP e por quê"""

    action: Action
    minutes: int
    author: str
    attack_type: AttackType
    justification: str
    confidence: int | None = None
    adjustment: str = ""
    seconds: float | None = None


def collect_facts(
    events: list[dict[str, Any]],
    local_network: bool = False,
    during_ddos: bool = False,
    watched_before: bool = False,
    previous_blocks: int = 0,
    reputation: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Resume os eventos de um IP em fatos numéricos.

    Só saem daqui contagens e categorias definidas por este código. Texto escrito pelo atacante,
    como o nome de usuário, nunca é repassado: é isso que impede alguém de dar ordens à IA pelo log.
    """
    failed = [e for e in events if e["kind"] == "login_falhou"]
    failed_ports = {e["details"]["port"] for e in failed}
    # Uma conexão recusada sem senha testada conta como uma tentativa; com senha testada, já foi contada acima
    refused = {
        e["details"]["port"]: e
        for e in events
        if e["kind"] == "conexao_recusada" and e["details"]["port"] not in failed_ports
    }
    attempts = failed + list(refused.values())
    times = sorted(e["time"] for e in attempts)
    accepted = [(e["time"], e["details"].get("user")) for e in events if e["kind"] == "login_aceito"]
    decoy = [e for e in events if e["kind"] == "porta_isca"]
    floods = [e["details"] for e in events if e["kind"] == "enxurrada"]
    injections = [e for e in events if e["kind"] == "injecao_sql"]

    def peak(measure: str) -> int:
        return max((flood["amount"] for flood in floods if flood["measure"] == measure), default=0)

    return {
        "janela_em_minutos": EVIDENCE_WINDOW // 60,
        "origem": "rede local" if local_network else "internet",
        "falhas_de_login": len(attempts),
        # Conexões barradas pelo próprio SSH não informam o usuário: user e known vêm como None
        "usuarios_distintos": len({e["details"]["user"] for e in attempts} - {None}),
        "usuarios_inexistentes": len({e["details"]["user"] for e in attempts if e["details"]["known"] is False}),
        "mirou_contas_visadas": any(e["details"]["user"] in COMMON_TARGETS for e in attempts),
        "segundos_entre_tentativas": round((times[-1] - times[0]) / (len(times) - 1), 1) if len(times) > 1 else None,
        "login_aceito_apos_falhas": any(
            sum(a["time"] <= login_time and a["details"]["user"] == user for a in attempts) >= FAILURES_BEFORE_LOGIN
            for login_time, user in accepted
        ),
        "contatos_na_porta_isca": len(decoy),
        "protocolos_na_porta_isca": sorted({e["details"]["protocol"] for e in decoy}),
        # Os sensores só relatam o que passa do comum: 0 quer dizer que não houve pico
        "pico_de_conexoes_abertas": peak("conexoes"),
        "conexoes_sem_pedido_completo": peak("sem_pedido"),
        "pico_de_requisicoes_por_segundo": peak("requisicoes"),
        "ips_na_mesma_enxurrada": max((flood["ips"] for flood in floods), default=0),
        "ddos_de_outros_ips_em_andamento": during_ddos and not floods,
        "tentativas_de_injecao_de_sql": len(injections),
        "tecnicas_de_injecao_de_sql": sorted({name for e in injections for name in e["details"]["techniques"]}),
        "ja_estava_em_monitoramento": watched_before,
        "bloqueios_nos_ultimos_30_dias": previous_blocks,
        "reputacao": reputation or {},
    }


def points_for(table: Iterable[tuple[int, int]], value: int) -> int:
    """Pontos do primeiro nível da tabela que o valor alcança, ou 0"""
    return next((points for minimum, points in table if value >= minimum), 0)


def is_distributed(facts: dict[str, Any]) -> bool:
    """Diz se o IP participa de um ataque de muitos IPs ao mesmo tempo (DDoS)"""
    # Decisões guardadas por versões anteriores não têm este fato
    return points_for(DISTRIBUTED_POINTS, facts.get("ips_na_mesma_enxurrada", 0)) > 0


def reveals_ddos(event: dict[str, Any]) -> bool:
    """Diz se o evento faz parte de um ataque de muitos IPs, e não de um pico de visitas"""
    if event["kind"] != "enxurrada":
        return event["kind"] in ("syn_flood", "udp_flood", "icmp_flood")
    # Dezenas de conexões vindas de vários IPs podem ser só muita gente, porque operadoras põem centenas de clientes
    # atrás de cada um. É um ataque conjunto quando não completam pedidos, ou quando pedem demais
    details = event["details"]
    return details["measure"] != "conexoes" and points_for(DISTRIBUTED_POINTS, details["ips"]) > 0


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


def _slow_password_mistakes(facts: dict[str, Any]) -> bool:
    """Pessoa errando a própria senha: poucas contas, tentativas espaçadas, sem mirar as contas visadas"""
    pace = facts["segundos_entre_tentativas"]
    return bool(
        facts["falhas_de_login"]
        and not facts["mirou_contas_visadas"]
        and facts["usuarios_inexistentes"] == 0
        and (pace is None or pace >= SLOW_LOGIN_SECONDS)
    )


def _shared_address_flood_points(facts: dict[str, Any]) -> tuple[int, int, int]:
    """Pontos de enxurrada, sem somar o movimento normal de muita gente atrás do mesmo IP"""
    connections = points_for(OPEN_CONNECTION_POINTS, facts["pico_de_conexoes_abertas"])
    idle = points_for(IDLE_CONNECTION_POINTS, facts["conexoes_sem_pedido_completo"])
    requests = points_for(REQUEST_POINTS, facts["pico_de_requisicoes_por_segundo"])
    joint = is_distributed(facts) and (
        facts["conexoes_sem_pedido_completo"] or facts["pico_de_requisicoes_por_segundo"]
    )
    # Operadora em pico: dezenas de conexões e dezenas de pedidos. Sozinhas, as duas medidas médias não são um ataque
    if connections == MEDIUM_SCORE and requests == MEDIUM_SCORE and not idle and not joint:
        connections = 0
    # Escritório: muita gente navegando, e alguém de lá erra a senha com calma
    if connections == MEDIUM_SCORE and _slow_password_mistakes(facts) and not idle:
        connections = 0
    return connections, idle, requests


def assess(facts: dict[str, Any]) -> Assessment:
    """Mede a evidência. A reputação sozinha nunca chega ao nível médio"""
    abuse = facts["reputacao"].get("abuseipdb_confianca") or 0
    detections = facts["reputacao"].get("virustotal_deteccoes") or 0
    joint = facts["conexoes_sem_pedido_completo"] or facts["pico_de_requisicoes_por_segundo"]  # como em reveals_ddos
    intrusion = (
        points_for(LOGIN_FAILURE_POINTS, facts["falhas_de_login"])
        or facts["contatos_na_porta_isca"]
        or facts["tentativas_de_injecao_de_sql"]
    )
    connections, idle, requests = _shared_address_flood_points(facts)
    evidence = [
        (
            points_for(LOGIN_FAILURE_POINTS, facts["falhas_de_login"]),
            _count(facts["falhas_de_login"], "falha de login", "falhas de login"),
        ),
        (
            points_for(DECOY_CONTACT_POINTS, facts["contatos_na_porta_isca"]),
            _count(facts["contatos_na_porta_isca"], "contato na porta-isca", "contatos na porta-isca"),
        ),
        (connections, f"{facts['pico_de_conexoes_abertas']} conexões abertas ao mesmo tempo"),
        (
            idle,
            _count(facts["conexoes_sem_pedido_completo"], "conexão", "conexões") + " sem um pedido completo",
        ),
        (requests, f"{facts['pico_de_requisicoes_por_segundo']} requisições por segundo"),
        (
            points_for(DISTRIBUTED_POINTS, facts["ips_na_mesma_enxurrada"]) if joint else 0,
            f"ataque conjunto de {facts['ips_na_mesma_enxurrada']} IPs",
        ),
        (
            points_for(SQL_INJECTION_POINTS, facts["tentativas_de_injecao_de_sql"]),
            _count(facts["tentativas_de_injecao_de_sql"], "tentativa", "tentativas") + " de injeção de SQL",
        ),
        (
            points_for(UNKNOWN_USER_POINTS, facts["usuarios_inexistentes"]),
            _count(facts["usuarios_inexistentes"], "usuário inexistente", "usuários inexistentes"),
        ),
        (
            DURING_DDOS_POINTS if intrusion and facts["ddos_de_outros_ips_em_andamento"] else 0,
            "durante um DDoS de outros IPs",
        ),
        (WATCHED_BEFORE_POINTS if facts["ja_estava_em_monitoramento"] else 0, "já estava em monitoramento"),
        (
            PREVIOUS_BLOCK_POINTS if facts["bloqueios_nos_ultimos_30_dias"] else 0,
            "já foi bloqueado nos últimos 30 dias",
        ),
        (points_for(ABUSEIPDB_POINTS, abuse), f"AbuseIPDB: {abuse}% de confiança de abuso"),
        (points_for(VIRUSTOTAL_POINTS, detections), f"VirusTotal: {_count(detections, 'detecção', 'detecções')}"),
    ]
    reasons = [reason for points, reason in evidence if points]
    if facts["login_aceito_apos_falhas"]:
        reasons.append("login aceito logo após as falhas")
    return Assessment(sum(points for points, _ in evidence), reasons)


def attack_type(facts: dict[str, Any]) -> AttackType:
    """Classifica o ataque. Se houver mais de um, fica o mais grave"""
    if facts["login_aceito_apos_falhas"] and facts["falhas_de_login"] >= 5:
        return "conta comprometida"
    if facts["tentativas_de_injecao_de_sql"]:
        return "injeção de SQL"
    if facts["ips_na_mesma_enxurrada"]:
        return "negação de serviço"
    if facts["usuarios_inexistentes"] >= 3:
        return "enumeração de usuários"
    if facts["falhas_de_login"] >= 5:
        return "força bruta"
    if facts["contatos_na_porta_isca"]:
        return "varredura"
    if facts["login_aceito_apos_falhas"]:
        return "erro de senha"
    return "indeterminado"


def _fast_login(facts: dict[str, Any]) -> bool:
    pace = facts["segundos_entre_tentativas"]
    return pace is not None and pace <= FAST_LOGIN_SECONDS


def flood_requires_block(facts: dict[str, Any]) -> bool:
    """Enxurrada que já tira o serviço do ar, mesmo que no meio dela alguém tenha entrado na conta"""
    idle = facts["conexoes_sem_pedido_completo"]
    requests = facts["pico_de_requisicoes_por_segundo"]
    connections = facts["pico_de_conexoes_abertas"]
    if idle >= 10 or requests >= 100 or connections >= 150 or facts["contatos_na_porta_isca"] >= 3:
        return True
    return is_distributed(facts) and bool(idle or requests)


def password_was_found(facts: dict[str, Any]) -> bool:
    """Muitas falhas rápidas e depois um login: não é o dono que lembrou a senha"""
    return facts["login_aceito_apos_falhas"] and facts["falhas_de_login"] >= COMPROMISE_FAILURES and _fast_login(facts)


def corroborated_intrusion(facts: dict[str, Any]) -> bool:
    """Força bruta curta que, sozinha, não chega a 70 pontos, mas já não tem explicação inocente"""
    if not _fast_login(facts) or facts["falhas_de_login"] < 4:
        return False
    reputation = facts["reputacao"]
    notorious = (reputation.get("abuseipdb_confianca") or 0) >= 75 or (reputation.get("virustotal_deteccoes") or 0) >= 3
    invading_in_ddos = facts["ddos_de_outros_ips_em_andamento"] and (
        facts["mirou_contas_visadas"] or facts["falhas_de_login"] >= 5
    )
    return bool(
        facts["usuarios_inexistentes"] >= 4
        or facts["bloqueios_nos_ultimos_30_dias"]
        or notorious
        or facts["contatos_na_porta_isca"]
        or facts["ja_estava_em_monitoramento"]
        or invading_in_ddos
    )


def rule_decision(facts: dict[str, Any], assessment: Assessment) -> Decision:
    """Decisão de reserva, para quando a IA não responde"""
    action: Action = "registrar"
    minutes = 0
    owner_maybe = facts["login_aceito_apos_falhas"] and facts["falhas_de_login"] >= 5 and not password_was_found(facts)
    if (
        flood_requires_block(facts)
        or password_was_found(facts)
        or (not owner_maybe and (assessment.score >= HIGH_SCORE or corroborated_intrusion(facts)))
    ):
        action = "bloquear"
        minutes = RULE_REPEAT_BLOCK_MINUTES if facts["bloqueios_nos_ultimos_30_dias"] else RULE_BLOCK_MINUTES
    elif owner_maybe or assessment.score >= MEDIUM_SCORE:
        action = "monitorar"
    justification = "; ".join(assessment.reasons)
    return Decision(action, minutes, "regras", attack_type(facts), justification[:1].upper() + justification[1:] + ".")


def max_block_minutes(score: int) -> int:
    """Quanto mais fraca a evidência, mais curto o bloqueio máximo"""
    return points_for(MAX_BLOCK_MINUTES, score)


def sql_injection_only(facts: dict[str, Any]) -> bool:
    """Diz se a única evidência contra o IP é injeção de SQL, vista no log depois do pedido"""
    flood = (
        facts["pico_de_conexoes_abertas"]
        or facts["conexoes_sem_pedido_completo"]
        or facts["pico_de_requisicoes_por_segundo"]
    )
    intrusion = facts["falhas_de_login"] or facts["contatos_na_porta_isca"]
    return bool(facts["tentativas_de_injecao_de_sql"] and not flood and not intrusion)


def apply_guardrails(
    decision: Decision,
    assessment: Assessment,
    protected_reason: str | None = None,
    facts: dict[str, Any] | None = None,
) -> Decision:
    """Limites que valem para qualquer decisão, venha da IA ou das regras"""
    if decision.action == "bloquear" and protected_reason:
        return replace(decision, action="monitorar", minutes=0, adjustment=f"não bloqueado: o IP {protected_reason}")
    if decision.action == "bloquear" and facts and sql_injection_only(facts):
        return replace(
            decision,
            action="monitorar",
            minutes=0,
            adjustment="injeção de SQL sozinha não bloqueia o IP: o pedido já chegou, e o endereço pode ser compartilhado",
        )
    if decision.action == "bloquear":
        minutes = min(max(decision.minutes, MIN_BLOCK_MINUTES), max_block_minutes(assessment.score))
        if minutes != decision.minutes:
            return replace(decision, minutes=minutes, adjustment=f"duração ajustada de {decision.minutes} min")
        return decision
    if decision.action == "registrar" and assessment.score >= HIGH_SCORE:
        return replace(decision, action="monitorar", adjustment="evidência forte não pode ser ignorada")
    return decision
