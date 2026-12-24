import json
from types import SimpleNamespace

import pytest
import requests

from threat_intelligence import ThreatIntelligence

PUBLIC_IP = "45.33.32.156"


@pytest.fixture
def intel(clock):
    config = SimpleNamespace(
        vt_api_key="chave-falsa", abuse_ipdb_key="chave-falsa", openai_api_key="", ai_max_per_hour=1
    )
    return ThreatIntelligence(config, clock)


def respond(monkeypatch, status=200, content="", headers=None):
    """Troca a internet por uma resposta fixa e devolve a lista de endereços consultados"""
    asked = []

    def get(url, **kwargs):
        asked.append(url)
        return SimpleNamespace(status_code=status, content=content, headers=headers or {})

    monkeypatch.setattr(requests, "get", get)
    return asked


def test_le_as_respostas_das_apis(monkeypatch, intel):
    respond(monkeypatch, content='{"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "harmless": 60}}}}')
    assert intel.check_virustotal(PUBLIC_IP) == {"malicious": 4}
    respond(monkeypatch, content='{"data": {"abuseConfidenceScore": 90, "totalReports": 12, "isTor": false}}')
    assert intel.check_abuseipdb(PUBLIC_IP) == {"abuse_confidence_score": 90, "total_reports": 12}


@pytest.mark.parametrize(
    "content",
    [
        "<html>Voltamos logo</html>",
        "null",
        "[]",
        '"manutenção"',
        '{"data": null}',
        '{"data": {"attributes": null}}',
        '{"data": {"attributes": {"last_analysis_stats": null}}}',
        '{"data": {"attributes": {"last_analysis_stats": {"malicious": "muitos"}}, "abuseConfidenceScore": "alta"}}',
    ],
)
def test_resposta_estranha_nao_impede_o_bloqueio(monkeypatch, agent, attack, storage, content):
    respond(monkeypatch, content=content)
    agent.config.vt_api_key = agent.config.abuse_ipdb_key = "chave-falsa"
    attack(12, ip=PUBLIC_IP)
    assert storage.active_block(PUBLIC_IP) and not agent.logger.errors()
    for check in (agent.threat_intel.check_virustotal, agent.threat_intel.check_abuseipdb):
        assert check(PUBLIC_IP) == {"error": "resposta em formato inesperado"}


def test_chave_colada_com_aspas_curvas_nao_impede_o_bloqueio(monkeypatch, agent, attack, storage, openai):
    # A falha acontece dentro da biblioteca HTTP, por isso o pedido é real, só que ao servidor local
    real_get = requests.get
    monkeypatch.setattr(requests, "get", lambda url, **options: real_get(openai.url, **options))
    agent.config.vt_api_key = agent.config.abuse_ipdb_key = agent.config.openai_api_key = "“chave”"
    attack(12, ip=PUBLIC_IP)
    assert storage.active_block(PUBLIC_IP) and not agent.logger.errors()
    assert agent.threat_intel.check_virustotal(PUBLIC_IP) == {"error": "chave com caracteres inválidos"}
    assert agent.threat_intel.ai_problem == "chave com caracteres inválidos"


@pytest.mark.parametrize("status, reason", [(401, "chave recusada"), (429, "limite"), (500, "HTTP 500")])
def test_explica_a_falha(monkeypatch, intel, status, reason):
    respond(monkeypatch, status)
    assert reason in intel.check_abuseipdb(PUBLIC_IP)["error"]


def test_sem_internet_nao_quebra(monkeypatch, intel):
    def fail(*args, **kwargs):
        raise requests.ConnectionError("detalhe interno")

    monkeypatch.setattr(requests, "get", fail)
    assert intel.check_virustotal(PUBLIC_IP) == {"error": "sem resposta (ConnectionError)"}


def test_nao_consulta_ip_privado_nem_sem_chave(intel):
    assert "rede local" in intel.check_virustotal("192.168.0.10")["error"]
    intel.config.vt_api_key = ""
    assert "chave" in intel.check_virustotal(PUBLIC_IP)["error"]


@pytest.mark.parametrize(
    "detections, confidence, level",
    [
        (0, 0, "BAIXO"),
        (0, 100, "ALTO"),
        (3, 0, "ALTO"),
        (1, 0, "MÉDIO"),
        (None, 30, "MÉDIO"),
        (None, None, "SEM DADOS"),
    ],
)
def test_ip_limpo_e_diferente_de_sem_dados(intel, detections, confidence, level):
    virustotal = {"error": "x"} if detections is None else {"malicious": detections}
    abuseipdb = {"error": "x"} if confidence is None else {"abuse_confidence_score": confidence}
    assert intel.analyze_threat_intelligence(virustotal, abuseipdb) == level


def test_reputacao_traz_so_o_que_as_fontes_responderam(monkeypatch, intel):
    answers = {
        "virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 4}}}},
        "abuseipdb": {"data": {"abuseConfidenceScore": 90, "totalReports": 12}},
    }

    def get(url, **kwargs):
        name = "virustotal" if "virustotal" in url else "abuseipdb"
        content = json.dumps(answers.get(name))
        return SimpleNamespace(status_code=200 if name in answers else 500, content=content, headers={})

    monkeypatch.setattr(requests, "get", get)
    assert intel.reputation(PUBLIC_IP) == {"virustotal_deteccoes": 4, "abuseipdb_confianca": 90}
    del answers["abuseipdb"]
    assert intel.reputation(PUBLIC_IP) == {"virustotal_deteccoes": 4}


@pytest.mark.parametrize(
    "status, headers, seconds",
    [
        (429, {"Retry-After": "3600"}, 3600),
        (429, {}, 60),
        (500, {}, 60),
    ],
)
def test_fonte_com_problema_descansa_antes_da_proxima_consulta(monkeypatch, intel, clock, status, headers, seconds):
    asked = respond(monkeypatch, status, headers=headers)
    first = intel.check_abuseipdb(PUBLIC_IP)
    clock.advance(seconds - 1)
    assert intel.check_abuseipdb(PUBLIC_IP) == first and len(asked) == 1
    clock.advance(1)
    intel.check_abuseipdb(PUBLIC_IP)
    assert len(asked) == 2


def test_reputacao_pesa_na_decisao_e_e_consultada_uma_vez_por_dia(agent, attack, storage, clock, monkeypatch):
    asked = []
    monkeypatch.setattr(agent.threat_intel, "reputation", lambda ip: asked.append(ip) or {"abuseipdb_confianca": 95})
    attack(3, ip=PUBLIC_IP)
    decision = storage.recent_decisions()[0]
    assert decision["score"] == 35 and "AbuseIPDB: 95% de confiança de abuso" in decision["reasons"]
    attack(7, ip=PUBLIC_IP)
    assert len(asked) == 1
    clock.advance(24 * 60 * 60)
    attack(3, ip=PUBLIC_IP)
    assert len(asked) == 2
