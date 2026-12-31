"""O placar só vale se os casos forem justos e a conta estiver certa"""

import json

from config import Config
from evaluation import CASES, compare
from risk import assess, sql_injection_only
from threat_intelligence import ThreatIntelligence

ATTACKS = sum(case.should_block for case in CASES)
SQL_ONLY = sum(sql_injection_only(case.facts) for case in CASES)
HOLD = len(CASES) - ATTACKS


def evaluate():
    return "\n".join(compare(ThreatIntelligence(Config())))


def test_so_ha_casos_que_o_agente_mandaria_julgar():
    """Sem pontos o agente nem pede uma decisão, e um caso repetido contaria em dobro"""
    assert all(assess(case.facts).score > 0 for case in CASES)
    situations = {json.dumps(case.facts, sort_keys=True) for case in CASES}
    assert len(situations) == len({case.story for case in CASES}) == len(CASES)


def test_sem_a_chave_mede_so_as_regras():
    report = evaluate()
    assert "Regras de reserva: " in report and "A IA não foi avaliada: chave não configurada no .env." in report
    assert "Descobre a senha do root" in report and "IA (" not in report


def test_mede_a_ia_com_os_mesmos_casos(openai):
    openai.answer["justificativa"] = "Na dúvida, bloqueio."
    ai = evaluate().split("\n\n")[-1]
    assert len(openai.requests) == len(CASES)
    # A trava impede bloquear só por SQL: a IA que manda bloquear tudo ainda acerta esses casos
    right = ATTACKS + SQL_ONLY
    harmed = HOLD - SQL_ONLY
    assert ai.startswith(f"IA (gpt-6-luna): {right} de {len(CASES)} acertos")
    assert f"Ataques que deixou seguir: 0 de {ATTACKS}\n" in ai
    assert f"Quem não devia bloquear e bloqueou: {harmed} de {HOLD}\n" in ai
    assert 'Esbarra uma vez na porta-isca (bloquear: "Na dúvida, bloqueio.")' in ai and "Tempo médio" in ai


def test_so_observar_um_ataque_conta_como_erro(openai):
    openai.answer["acao"] = "monitorar"
    ai = evaluate().split("\n\n")[-1]
    assert f"Ataques que deixou seguir: {ATTACKS} de {ATTACKS}\n" in ai
    assert "Quem não devia bloquear e bloqueou: 0 de" in ai


def test_se_a_ia_para_no_meio_valem_as_regras_como_no_agente(openai, monkeypatch):
    monkeypatch.setenv("IA_MAX_POR_HORA", "10")
    assert f"Em {len(CASES) - 10} casos a IA não respondeu (limite de 10 consultas por hora" in evaluate()
