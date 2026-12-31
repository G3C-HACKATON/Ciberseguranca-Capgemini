import time
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from config import Config
from conftest import ImmediateWorkers, MemoryLogger
from firewall import FirewallError, SimulatedFirewall
from front import plain
from network_monitor import parse_sshd_message
from notification import NotificationSystem
from security_agent import SecurityAgent
from storage import Storage
from threat_intelligence import ThreatIntelligence
from traffic import FloodMeter

MAIN = str(Path(__file__).resolve().parent.parent / "main.py")
ATTACKER = "203.0.113.5"


@pytest.fixture
def panel():
    st.cache_resource.clear()
    yield AppTest.from_file(MAIN, default_timeout=30)
    st.cache_resource.clear()


@pytest.fixture
def live_agent():
    """Agente no mesmo banco que o painel vai abrir, já com um ataque respondido"""
    config, logger = Config(), MemoryLogger()
    storage = Storage(config.database)
    agent = SecurityAgent(
        config,
        logger,
        storage,
        SimulatedFirewall(),
        NotificationSystem(config, storage, logger),
        ThreatIntelligence(config),
        workers=ImmediateWorkers(),
    )
    for port in range(12):
        agent.submit(
            {**parse_sshd_message(f"Failed password for root from {ATTACKER} port {port} ssh2"), "time": time.time()}
        )
        agent.step()
    yield agent
    storage.close()


def texts(elements):
    return " | ".join(str(element.value) for element in elements)


def test_sem_agente_o_painel_avisa_que_nada_e_monitorado(panel):
    panel.run()
    assert not panel.exception
    assert "Agente parado" in texts(panel.error) and "demonstração" in texts(panel.info)


def test_mostra_o_que_o_agente_decidiu(panel, live_agent):
    panel.run()
    assert not panel.exception and not panel.error
    values = {metric.label: metric.value for metric in panel.metric}
    assert values == {"Bloqueados agora": "1", "Em observação": "1", "Decisões em 24h": "3", "Decididas pela IA": "0%"}
    assert "Agente ativo" in texts(panel.markdown) and "bloqueado por 1h" in texts(panel.markdown)
    # Três decisões sobre o mesmo atacante aparecem como um cartão com a trajetória
    assert texts(panel.markdown).count(ATTACKER) == 1
    assert "antes: registrado → em observação" in texts(panel.caption).replace("\\", "")


def test_ataque_distribuido_ocupa_um_cartao_e_nao_esconde_o_outro_ataque(panel, live_agent):
    bots = [f"198.51.100.{n}" for n in range(1, 16)]
    for event in FloodMeter("sem_pedido").update(dict.fromkeys(bots, 5)):
        live_agent.submit({**event, "time": time.time()})
        live_agent.step()
    panel.run()
    assert not panel.exception
    cards = texts(panel.markdown).replace("\\", "")
    assert "**Ataque conjunto de 15 IPs** · cada um bloqueado por 1h" in cards
    assert f"**{ATTACKER}** · bloqueado por 1h" in cards and "**198.51.100." not in cards
    assert "negação de serviço" in texts(panel.caption).replace("\\", "")
    assert {metric.label: metric.value for metric in panel.metric}["Bloqueados agora"] == "16"


def test_icmp_e_proxy_aparecem_no_painel(panel, live_agent):
    live_agent.submit(
        {"source": "trafego", "ip": "", "kind": "icmp_flood", "details": {"rate": 1800}, "time": time.time()}
    )
    live_agent.submit(
        {
            "source": "trafego",
            "ip": "",
            "kind": "proxy_na_frente",
            "details": {"ips": ["104.16.0.9"], "conexoes": 120},
            "time": time.time(),
        }
    )
    live_agent.step()
    live_agent.step()
    panel.run()
    assert not panel.exception
    assert "ICMP flood em andamento" in texts(panel.error).replace("\\", "")
    assert "Poucos IPs concentram as conexões do site" in texts(panel.warning).replace("\\", "")
    assert "IPS_PROTEGIDOS" in texts(panel.warning).replace("\\", "")


def test_syn_flood_aparece_enquanto_dura(panel, live_agent):
    def report(contained, ago):
        details = {"rate": 8700, "contained": contained}
        event = {"source": "trafego", "ip": "", "kind": "syn_flood", "details": details, "time": time.time() - ago}
        live_agent.submit(event)
        live_agent.step()
        panel.run()
        assert not panel.exception
        return texts(panel.warning).replace("\\", ""), texts(panel.error).replace("\\", "")

    assert report(contained=True, ago=60) == ("", ""), "um ataque que já acabou não é um aviso"
    warning, error = report(contained=True, ago=2)
    assert "SYN flood em andamento" in warning and "8.700 pedidos" in warning and not error
    warning, error = report(contained=False, ago=0)
    assert "net.ipv4.tcp_syncookies=1" in error and not warning


def test_a_trajetoria_nao_chama_de_bloqueado_o_que_falhou(panel, live_agent, monkeypatch):
    def refuse(ip, seconds):
        raise FirewallError("sem permissão")

    live_agent.unblock_ip(ATTACKER)
    monkeypatch.setattr(live_agent.firewall, "block", refuse)
    for port in range(100, 120):
        live_agent.submit(
            {**parse_sshd_message(f"Failed password for root from {ATTACKER} port {port} ssh2"), "time": time.time()}
        )
        live_agent.step()
    panel.run()
    caption = texts(panel.caption).replace("\\", "")
    assert "antes: bloqueado → registrado → em observação → falha ao bloquear" in caption


def test_mostra_quem_decide(panel, openai, live_agent):
    panel.run()
    assert "Quem decide: 🤖\ufe0f IA (gpt-6-luna)" in texts(panel.markdown).replace("\\", "")
    openai.failure = (401, "invalid_api_key")
    live_agent.threat_intel.check_ai()
    live_agent._send_heartbeat()
    panel.run()
    assert "regras de reserva, pois a IA está indisponível (chave recusada)" in texts(panel.markdown).replace("\\", "")


def test_o_painel_nao_age_sozinho(panel, live_agent, commands):
    """Abrir e recarregar a página não cria eventos, decisões nem comandos"""
    before = len(live_agent.storage.events_since(0)), len(live_agent.storage.recent_decisions())
    for _ in range(5):
        panel.run()
    assert (len(live_agent.storage.events_since(0)), len(live_agent.storage.recent_decisions())) == before
    assert commands == []


def test_desbloquear_pelo_painel_chega_ao_agente(panel, live_agent):
    panel.run()
    panel.text_input(key="manual_ip").set_value(ATTACKER).run()
    next(button for button in panel.button if button.label == "Desbloquear").click().run()
    assert "Aguardando" in texts(panel.info)
    live_agent.step()
    panel.run()
    assert "desbloqueado" in texts(panel.success)
    assert not live_agent.firewall.is_blocked(ATTACKER)


def test_pedido_invalido_nem_sai_do_painel(panel, live_agent):
    panel.run()
    panel.text_input(key="manual_ip").set_value("1.2.3.4; reboot").run()
    next(button for button in panel.button if button.label == "Bloquear por 1h").click().run()
    assert live_agent.storage.pending_requests() == [] and "válido" in texts(panel.toast)


def test_resultado_da_pesquisa_permanece_apos_atualizar(panel, live_agent):
    panel.run()
    panel.sidebar.text_input[0].set_value(ATTACKER)
    next(button for button in panel.button if button.label == "Pesquisar").click().run()
    for _ in range(3):
        panel.run()
        assert "reputação: **sem dados**" in texts(panel.sidebar.markdown)
        assert "bloqueado por 1h" in texts(panel.sidebar.caption)


def test_configuracao_errada_e_explicada(panel, monkeypatch):
    monkeypatch.setenv("MODO", "turbo")
    panel.run()
    assert "MODO deve ser" in texts(panel.error)


def test_texto_externo_nao_vira_link():
    assert plain("[clique](http://x)") == r"\[clique\]\(http\://x\)"
