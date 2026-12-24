from types import SimpleNamespace

import pytest
import requests

from threat_intelligence import ThreatIntelligence

PUBLIC_IP = "45.33.32.156"


@pytest.fixture
def intel():
    return ThreatIntelligence(SimpleNamespace(vt_api_key="chave-falsa", abuse_ipdb_key="chave-falsa"))


def respond(monkeypatch, status=200, body=None):
    monkeypatch.setattr(requests, "get", lambda *a, **k: SimpleNamespace(status_code=status, json=lambda: body))


def test_le_as_respostas_das_apis(monkeypatch, intel):
    respond(monkeypatch, body={"data": {"attributes": {"last_analysis_stats": {"malicious": 4}}}})
    assert intel.check_virustotal(PUBLIC_IP)["malicious"] == 4
    respond(monkeypatch, body={"data": {"abuseConfidenceScore": 90, "totalReports": 12}})
    assert intel.check_abuseipdb(PUBLIC_IP)["abuse_confidence_score"] == 90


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


@pytest.mark.parametrize("detections, confidence, level", [
    (0, 0, "BAIXO"), (0, 100, "ALTO"), (3, 0, "ALTO"), (1, 0, "MÉDIO"), (None, 30, "MÉDIO"), (None, None, "SEM DADOS"),
])
def test_ip_limpo_e_diferente_de_sem_dados(intel, detections, confidence, level):
    virustotal = {"error": "x"} if detections is None else {"malicious": detections}
    abuseipdb = {"error": "x"} if confidence is None else {"abuse_confidence_score": confidence}
    assert intel.analyze_threat_intelligence(virustotal, abuseipdb) == level
