"""Apuração dos fatos, medida da evidência e travas sobre cada decisão"""

from dataclasses import dataclass, replace

from config import (
    ABUSEIPDB_POINTS,
    DECOY_CONTACT_POINTS,
    EVIDENCE_WINDOW,
    HIGH_SCORE,
    LOGIN_FAILURE_POINTS,
    MAX_BLOCK_MINUTES,
    MEDIUM_SCORE,
    MIN_BLOCK_MINUTES,
    RULE_BLOCK_MINUTES,
    RULE_REPEAT_BLOCK_MINUTES,
    UNKNOWN_USER_POINTS,
    VIRUSTOTAL_POINTS,
    WATCHED_BEFORE_POINTS,
)

ACTIONS = ("registrar", "monitorar", "bloquear")
ATTACK_TYPES = (
    "força bruta",
    "enumeração de usuários",
    "varredura",
    "conta comprometida",
    "erro de senha",
    "indeterminado",
)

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


@dataclass(frozen=True)
class Assessment:
    """Força da evidência contra um IP"""

    score: int
    reasons: list


@dataclass(frozen=True)
class Decision:
    """O que fazer com um IP e por quê"""

    action: str
    minutes: int
    author: str
    attack_type: str
    justification: str
    confidence: int | None = None
    adjustment: str = ""
    seconds: float | None = None


def collect_facts(events, local_network=False, watched_before=False, previous_blocks=0, reputation=None):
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
    accepted = [e["time"] for e in events if e["kind"] == "login_aceito"]
    decoy = [e for e in events if e["kind"] == "porta_isca"]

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
            sum(attempt <= login for attempt in times) >= FAILURES_BEFORE_LOGIN for login in accepted
        ),
        "contatos_na_porta_isca": len(decoy),
        "protocolos_na_porta_isca": sorted({e["details"]["protocol"] for e in decoy}),
        "ja_estava_em_monitoramento": watched_before,
        "bloqueios_nos_ultimos_30_dias": previous_blocks,
        "reputacao": reputation or {},
    }


def _points(table, value):
    return next((points for minimum, points in table if value >= minimum), 0)


def _count(number, singular, plural):
    return f"{number} {singular if number == 1 else plural}"


def assess(facts):
    """Mede a evidência. A reputação sozinha nunca chega ao nível médio"""
    abuse = facts["reputacao"].get("abuseipdb_confianca") or 0
    detections = facts["reputacao"].get("virustotal_deteccoes") or 0
    evidence = [
        (
            _points(LOGIN_FAILURE_POINTS, facts["falhas_de_login"]),
            _count(facts["falhas_de_login"], "falha de login", "falhas de login"),
        ),
        (
            _points(DECOY_CONTACT_POINTS, facts["contatos_na_porta_isca"]),
            _count(facts["contatos_na_porta_isca"], "contato na porta-isca", "contatos na porta-isca"),
        ),
        (
            _points(UNKNOWN_USER_POINTS, facts["usuarios_inexistentes"]),
            _count(facts["usuarios_inexistentes"], "usuário inexistente", "usuários inexistentes"),
        ),
        (WATCHED_BEFORE_POINTS if facts["ja_estava_em_monitoramento"] else 0, "já estava em monitoramento"),
        (_points(ABUSEIPDB_POINTS, abuse), f"AbuseIPDB: {abuse}% de confiança de abuso"),
        (_points(VIRUSTOTAL_POINTS, detections), f"VirusTotal: {_count(detections, 'detecção', 'detecções')}"),
    ]
    reasons = [reason for points, reason in evidence if points]
    if facts["login_aceito_apos_falhas"]:
        reasons.append("login aceito logo após as falhas")
    return Assessment(sum(points for points, _ in evidence), reasons)


def _attack_type(facts):
    if facts["login_aceito_apos_falhas"]:
        return "conta comprometida" if facts["falhas_de_login"] >= 5 else "erro de senha"
    if facts["usuarios_inexistentes"] >= 3:
        return "enumeração de usuários"
    if facts["falhas_de_login"] >= 5:
        return "força bruta"
    if facts["contatos_na_porta_isca"]:
        return "varredura"
    return "indeterminado"


def rule_decision(facts, assessment):
    """Decisão de reserva, para quando a IA não responde"""
    action, minutes = "registrar", 0
    if facts["login_aceito_apos_falhas"] and facts["falhas_de_login"] >= 5:
        # Pode ser o próprio dono da conta. Sem a IA para pesar o contexto, observar e avisar é o mais seguro
        action = "monitorar"
    elif assessment.score >= HIGH_SCORE:
        action = "bloquear"
        minutes = RULE_REPEAT_BLOCK_MINUTES if facts["bloqueios_nos_ultimos_30_dias"] else RULE_BLOCK_MINUTES
    elif assessment.score >= MEDIUM_SCORE:
        action = "monitorar"
    justification = "; ".join(assessment.reasons)
    return Decision(action, minutes, "regras", _attack_type(facts), justification[:1].upper() + justification[1:] + ".")


def max_block_minutes(score):
    """Quanto mais fraca a evidência, mais curto o bloqueio máximo"""
    return _points(MAX_BLOCK_MINUTES, score)


def apply_guardrails(decision, assessment, protected_reason=None):
    """Limites que valem para qualquer decisão, venha da IA ou das regras"""
    if decision.action == "bloquear" and protected_reason:
        return replace(decision, action="monitorar", minutes=0, adjustment=f"não bloqueado: o IP {protected_reason}")
    if decision.action == "bloquear":
        minutes = min(max(decision.minutes, MIN_BLOCK_MINUTES), max_block_minutes(assessment.score))
        if minutes != decision.minutes:
            return replace(decision, minutes=minutes, adjustment=f"duração ajustada de {decision.minutes} min")
        return decision
    if decision.action == "registrar" and assessment.score >= HIGH_SCORE:
        return replace(decision, action="monitorar", adjustment="evidência forte não pode ser ignorada")
    return decision
