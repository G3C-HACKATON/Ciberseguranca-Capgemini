import re
import threading

import pytest

import firewall
import security_agent
from conftest import ATTACKER
from firewall import FirewallError
from network_monitor import decoy_event, parse_sshd_message
from security_agent import describe_minutes


def test_forca_bruta_e_bloqueada_sem_ninguem_intervir(agent, storage, attack):
    attack(10)
    assert [d["action"] for d in reversed(storage.recent_decisions())] == ["registrar", "monitorar", "bloquear"]
    assert agent.firewall.is_blocked(ATTACKER)
    assert storage.active_block(ATTACKER)["author"] == "regras"
    assert agent.logger.errors() == []


def test_ip_bloqueado_nao_gera_mais_trabalho(storage, attack):
    attack(30)
    assert len(storage.recent_decisions()) == 3


def test_modo_observacao_diz_o_que_faria(agent, storage, attack):
    agent.config.mode = "observar"
    attack(10, ip="45.33.32.156")
    assert storage.recent_decisions()[0]["outcome"] == "seria bloqueado por 1h"
    assert agent.firewall.name == "simulado"


def test_quem_erra_a_senha_so_e_registrado(storage, attack):
    attack(3, user="maria", pace=6)
    assert storage.recent_decisions()[0]["action"] == "registrar"
    assert not storage.recent_alerts() and not storage.watchlist() and not storage.active_blocks()


def test_um_alerta_por_mudanca_de_gravidade(storage, attack):
    attack(10)
    assert len(storage.recent_alerts()) == 2  # monitorado e depois bloqueado
    assert all("DEMONSTRAÇÃO" in alert["message"] for alert in storage.recent_alerts())


def test_bloqueio_expira_sozinho_e_reincidente_fica_mais_tempo(agent, storage, clock, attack):
    attack(10)
    clock.advance(61 * 60)
    agent.step()
    assert not storage.active_blocks() and not agent.firewall.is_blocked(ATTACKER)
    attack(10)
    block = storage.active_block(ATTACKER)
    assert round((block["expires"] - block["created"]) / 3600) == 24


def test_evidencia_antiga_deixa_de_contar(storage, attack):
    attack(9, pace=200)
    assert storage.recent_decisions()[0]["score"] == 15


def test_monitorado_que_volta_pesa_mais(agent, storage, clock):
    agent.submit({**decoy_event(ATTACKER, "http"), "time": clock()})
    agent.step()
    assert storage.recent_decisions()[0]["action"] == "monitorar"
    clock.advance(20 * 60)
    agent.submit({**decoy_event(ATTACKER, "http"), "time": clock()})
    agent.step()
    assert storage.recent_decisions()[0]["score"] == 60


BOTS = [f"198.51.100.{n}" for n in range(1, 31)]


def test_ataque_distribuido_bloqueia_todos_e_gera_um_so_alerta(agent, storage, ddos, clock):
    """Cada IP sozinho seria só suspeito. Trinta alertas esconderiam os que importam"""
    ddos(BOTS)
    assert {block["ip"] for block in storage.active_blocks()} == set(BOTS)
    assert len(storage.recent_alerts(100)) == 1
    assert "negação de serviço (ataque conjunto de 30 IPs)" in storage.recent_alerts()[0]["message"]
    clock.advance(61 * 60)
    agent.step()
    ddos(BOTS)
    assert len(storage.recent_alerts(100)) == 2, "outro ataque, uma hora depois, é outro incidente"
    assert agent.logger.errors() == []


def test_pico_de_visitas_e_observado_e_nao_bloqueado(storage, ddos):
    """Operadoras de celular põem centenas de clientes atrás de cada IP. Todos com muitas conexões não é um ataque"""
    ddos(BOTS, 60, "conexoes")
    assert not storage.active_blocks() and len(storage.watchlist()) == len(BOTS)
    assert len(storage.recent_alerts(100)) == 1


def test_invasao_no_meio_de_um_ataque_distribuido_tem_alerta_proprio(storage, ddos, attack, agent, clock):
    ddos(BOTS)
    attack(5, ip="45.33.32.200")
    assert agent.firewall.is_blocked("45.33.32.200")
    event = parse_sshd_message("Accepted password for root from 45.33.32.200 port 9 ssh2")
    agent.submit({**event, "time": clock()})
    agent.step()
    messages = " ".join(alert["message"] for alert in storage.recent_alerts())
    assert "45.33.32.200" in messages and ("força bruta" in messages or "conta comprometida" in messages)


def syn_flood(clock, contained=True):
    details = {"rate": 8700, "contained": contained}
    return {"source": "trafego", "ip": "", "kind": "syn_flood", "details": details, "time": clock()}


def test_quem_tenta_invadir_durante_um_ddos_pesa_mais(agent, storage, ddos, attack, clock):
    """O DDoS pode ser só a distração. Um pico de visitas não é"""

    def score(ip):
        attack(5, ip=ip)
        return storage.recent_decisions(1, ip)[0]["score"]

    ddos(BOTS, 60, "conexoes")
    assert score("45.33.32.201") == 40
    ddos(BOTS)
    assert score("45.33.32.202") == 60
    assert "durante um DDoS de outros IPs" in storage.recent_decisions(1, "45.33.32.202")[0]["reasons"]
    clock.advance(11 * 60)
    assert score("45.33.32.203") == 40
    agent.handle_event(syn_flood(clock))
    assert score("45.33.32.204") == 60


def test_syn_flood_gera_um_aviso_por_ataque_e_nenhum_bloqueio(agent, storage, clock):
    """A origem dos pedidos pode ser falsa: bloquear puniria quem não tem nada com isso"""

    def report(contained, times=1):
        for _ in range(times):
            clock.advance(10)
            agent.submit(syn_flood(clock, contained))
            agent.step()

    report(contained=True, times=5)
    assert len(storage.recent_alerts()) == 1 and "8.700 pedidos" in storage.recent_alerts()[0]["message"]
    report(contained=False, times=5)
    assert len(storage.recent_alerts()) == 2 and "tcp_syncookies=1" in storage.recent_alerts()[0]["message"]
    clock.advance(11 * 60)
    report(contained=True)
    assert len(storage.recent_alerts()) == 3, "depois de uma pausa, é outro ataque"
    assert not storage.recent_decisions() and not storage.active_blocks() and not agent.logger.errors()


def test_udp_flood_gera_aviso_e_nenhum_bloqueio(agent, storage, clock):
    event = {"source": "trafego", "ip": "", "kind": "udp_flood", "details": {"rate": 2400}, "time": clock()}
    agent.handle_event(event)
    assert len(storage.recent_alerts()) == 1 and "2.400 datagramas" in storage.recent_alerts()[0]["message"]
    assert not storage.recent_decisions() and not storage.active_blocks()


def test_icmp_flood_gera_aviso_e_nenhum_bloqueio(agent, storage, clock):
    event = {"source": "trafego", "ip": "", "kind": "icmp_flood", "details": {"rate": 1800}, "time": clock()}
    agent.handle_event(event)
    assert len(storage.recent_alerts()) == 1 and "1.800 mensagens ICMP" in storage.recent_alerts()[0]["message"]
    assert not storage.recent_decisions() and not storage.active_blocks()


def test_proxy_na_frente_avisa_e_nao_bloqueia(agent, storage, clock):
    event = {
        "source": "trafego",
        "ip": "",
        "kind": "proxy_na_frente",
        "details": {"ips": ["104.16.0.9"], "conexoes": 120},
        "time": clock(),
    }
    agent.handle_event(event)
    assert len(storage.recent_alerts()) == 1 and "IPS_PROTEGIDOS" in storage.recent_alerts()[0]["message"]
    assert not storage.recent_decisions() and not storage.active_blocks()


def test_quem_faz_barulho_nao_esconde_o_ataque_de_outro(agent, storage, clock):
    """Um ataque pode ser só a distração para outro"""
    noise = {"source": "site", "ip": ATTACKER, "kind": "injecao_sql", "details": {"techniques": ["x"]}}
    for _ in range(20_000):
        agent.submit({**noise, "time": clock()})
    for port in range(10):
        event = parse_sshd_message(f"Failed password for root from 45.33.32.200 port {port} ssh2")
        agent.submit({**event, "time": clock()})
    for _ in range(security_agent.WAITING_PER_IP + 10):
        agent.step()
    assert agent.firewall.is_blocked("45.33.32.200")
    assert storage.recent_decisions(1, ATTACKER)[0]["action"] == "monitorar"
    assert not agent._waiting, "a contagem da fila deveria ter voltado a zero"


def test_o_historico_nao_atrasa_a_defesa(storage, attack):
    """Percorrer 30 dias de decisões a cada IP novo deixaria a defesa para trás num ataque de centenas"""
    queries = []
    storage._db.set_trace_callback(queries.append)
    attack(10)
    storage._db.set_trace_callback(None)
    plans = [
        step["detail"]
        for query in queries
        if query.startswith("SELECT")
        for step in storage._db.execute(f"EXPLAIN QUERY PLAN {query}")
    ]
    assert any("decisions" in plan for plan in plans) and any("events" in plan for plan in plans)
    assert not [plan for plan in plans if re.match("SCAN (TABLE )?(decisions|events)", plan)]


def test_num_ataque_de_muitos_ips_a_reputacao_nao_atrasa_a_defesa(storage, clock, monkeypatch):
    """Cada consulta externa leva um tempo, e a cota diária acabaria no primeiro ataque"""
    from config import Config
    from conftest import MemoryLogger
    from firewall import SimulatedFirewall
    from notification import NotificationSystem
    from security_agent import SecurityAgent
    from threat_intelligence import ThreatIntelligence
    from traffic import FloodMeter

    config, logger, asked = Config(), MemoryLogger(), []
    agent = SecurityAgent(
        config,
        logger,
        storage,
        SimulatedFirewall(clock),
        NotificationSystem(config, storage, logger),
        ThreatIntelligence(config),
        clock=clock,
    )
    monkeypatch.setattr(agent.threat_intel, "reputation", lambda ip: asked.append(ip) or {})
    for event in FloodMeter("sem_pedido", clock).update(dict.fromkeys(BOTS, 5)):
        agent.submit({**event, "time": clock()})
    while not agent._queue.empty():
        agent.step()
    agent._workers.shutdown(wait=True)
    assert len(storage.active_blocks()) == len(BOTS) and asked == []


def test_falha_do_firewall_nao_vira_bloqueio(agent, storage, attack, monkeypatch):
    def refuse(ip, seconds):
        raise FirewallError("sem permissão")

    monkeypatch.setattr(agent.firewall, "block", refuse)
    attack(10)
    assert not storage.active_blocks()
    assert "falha ao bloquear: sem permissão" in storage.recent_decisions()[0]["outcome"]
    assert "falha ao bloquear" in storage.recent_alerts()[0]["message"]


def test_insiste_no_bloqueio_que_falhou(agent, storage, attack, clock, monkeypatch):
    """Uma falha passageira do firewall não pode deixar o atacante solto até ele piorar"""
    block, failures = agent.firewall.block, ["ocupado", "ocupado"]

    def busy(ip, seconds):
        if failures:
            raise FirewallError(failures.pop())
        block(ip, seconds)

    monkeypatch.setattr(agent.firewall, "block", busy)
    attack(10)
    assert not agent.firewall.is_blocked(ATTACKER)
    for _ in range(3):
        clock.advance(5)
        agent.step()
    assert agent.firewall.is_blocked(ATTACKER) and storage.active_block(ATTACKER)["author"] == "regras"
    assert [d["outcome"] for d in storage.recent_decisions(2)] == ["bloqueado por 1h", "falha ao bloquear: ocupado"]
    assert len(storage.recent_alerts()) == 2 and not agent._to_retry


def test_desiste_do_bloqueio_que_falhou_quando_a_evidencia_vence(agent, attack, clock, monkeypatch):
    tried = []

    def refuse(ip, seconds):
        tried.append(ip)
        raise FirewallError("sem permissão")

    monkeypatch.setattr(agent.firewall, "block", refuse)
    attack(10)
    attack(10, ip="198.51.100.7")
    tried.clear()
    clock.advance(5)
    agent.step()
    assert tried == [ATTACKER], "se o primeiro falha, tentar os outros só atrasaria a defesa"
    clock.advance(11 * 60)
    agent.step()
    assert len(tried) == 1 and not agent._to_retry


def test_ip_protegido_nunca_e_bloqueado(agent, storage, attack, monkeypatch):
    monkeypatch.setattr(firewall, "default_gateways", lambda: {"192.168.0.1"})
    attack(20, ip="192.168.0.1")
    assert not storage.active_blocks() and not agent.firewall.is_blocked("192.168.0.1")
    assert storage.recent_decisions()[0]["action"] == "monitorar"
    assert "roteador" in storage.recent_decisions()[0]["adjustment"]


def test_invasao_depois_de_uma_enxurrada_de_falhas_nao_passa_despercebida(agent, storage, clock, attack, monkeypatch):
    """O limite de eventos guardados por IP não pode descartar justamente o login que deu certo"""
    monkeypatch.setattr(security_agent, "EVENTS_PER_IP", 20)
    attack(30, ip="192.168.0.77")  # da rede local, então não é bloqueado e continua tentando
    event = parse_sshd_message("Accepted password for root from 192.168.0.77 port 999 ssh2")
    agent.submit({**event, "time": clock()})
    agent.step()
    assert storage.recent_decisions()[0]["attack_type"] == "conta comprometida"
    assert "conta comprometida" in storage.recent_alerts()[0]["message"]


def test_pedidos_do_painel(agent, storage, attack):
    attack(10)
    wanted = {
        storage.add_request("desbloquear", ATTACKER): ("feito", "desbloqueado"),
        storage.add_request("bloquear", "1.2.3.4; reboot"): ("recusado", "does not appear"),
        storage.add_request("bloquear", "127.0.0.1"): ("recusado", "própria máquina"),
        storage.add_request("bloquear", "198.51.100.9"): ("feito", "bloqueado por 1h"),
    }
    agent.step()
    for request_id, (status, text) in wanted.items():
        request = storage.request(request_id)
        assert request["status"] == status and text in request["reply"], request
    assert [block["ip"] for block in storage.active_blocks()] == ["198.51.100.9"]


def test_desbloqueio_manual_perdoa_as_evidencias_anteriores(agent, storage, attack):
    attack(10)
    agent.unblock_ip(ATTACKER)
    attack(2)
    assert not storage.active_blocks() and len(storage.recent_decisions()) == 3


def test_reiniciar_reaplica_os_bloqueios_que_valem(agent, clock, attack):
    attack(10)
    agent.firewall._expires.clear()  # como depois de reiniciar a máquina
    agent.restore_blocks()
    assert agent.firewall.is_blocked(ATTACKER)
    clock.advance(61 * 60)
    assert not agent.firewall.is_blocked(ATTACKER)


def test_bloqueio_apagado_por_outro_programa_e_reaplicado(agent, storage, attack):
    attack(10)
    agent.firewall._expires.clear()
    attack(1)
    assert agent.firewall.is_blocked(ATTACKER) and len(storage.recent_decisions()) == 3
    assert "tinha sumido" in agent.logger.lines[-1][1]


def test_bloqueio_que_sumiu_e_nao_volta_deixa_de_constar(agent, storage, attack, monkeypatch):
    attack(10)
    agent.firewall._expires.clear()

    def refuse(ip, seconds):
        raise FirewallError("sem permissão")

    monkeypatch.setattr(agent.firewall, "block", refuse)
    attack(5)
    assert not storage.active_blocks() and len(agent.logger.errors()) == 1


def test_quem_passa_a_ser_protegido_e_liberado_ao_reiniciar(agent, storage, attack):
    attack(10, ip="45.33.32.156")
    assert storage.active_blocks()
    agent.protected_ips = firewall.ProtectedIPs(["45.33.32.0/24"])
    agent.restore_blocks()
    assert not storage.active_blocks() and not agent.firewall.is_blocked("45.33.32.156")


def test_bloqueios_vencidos_saem_do_firewall_de_uma_vez(agent, storage, clock, ddos, monkeypatch):
    """O prazo do kernel fica para trás se a máquina for suspensa: quem manda é o banco.

    Os de um ataque grande vencem juntos, e soltar um por vez deixaria a defesa parada por segundos.
    """
    ddos(BOTS)
    restored = []
    monkeypatch.setattr(agent.firewall, "restore", lambda blocks: restored.append(sorted(blocks)))
    clock.advance(61 * 60)
    agent.step()
    assert restored == [[]] and not storage.active_blocks()


def test_erro_inesperado_na_decisao_e_registrado_e_nao_trava_o_ip(agent, storage, attack, monkeypatch):
    original = agent._carry_out
    monkeypatch.setattr(agent, "_carry_out", lambda *a: 1 / 0)
    attack(3)
    assert "ZeroDivisionError" in agent.logger.errors()[0]
    monkeypatch.setattr(agent, "_carry_out", original)
    attack(1)
    assert storage.recent_decisions()


def test_enxurrada_de_varias_threads_decide_uma_vez_por_nivel(storage, clock):
    """Com threads de verdade, o mesmo nível de evidência não pode gerar decisões repetidas"""
    from config import Config
    from conftest import MemoryLogger
    from firewall import SimulatedFirewall
    from notification import NotificationSystem
    from security_agent import SecurityAgent
    from threat_intelligence import ThreatIntelligence

    config, logger = Config(), MemoryLogger()
    agent = SecurityAgent(
        config,
        logger,
        storage,
        SimulatedFirewall(clock),
        NotificationSystem(config, storage, logger),
        ThreatIntelligence(config),
        clock=clock,
    )
    loop = threading.Thread(target=agent.run)
    loop.start()

    def flood(ip):
        for n in range(40):
            event = parse_sshd_message(f"Failed password for root from {ip} port {n + 1} ssh2")
            agent.submit({**event, "time": clock()})

    ips = [f"198.51.100.{n}" for n in range(1, 9)]
    floods = [threading.Thread(target=flood, args=(ip,)) for ip in ips]
    for thread in floods:
        thread.start()
    for thread in floods:
        thread.join()
    for _ in range(200):
        if len(storage.active_blocks()) == len(ips):
            break
        threading.Event().wait(0.05)
    agent.stop()
    loop.join(10)

    assert {block["ip"] for block in storage.active_blocks()} == set(ips)
    assert logger.errors() == []
    for ip in ips:
        actions = [d["action"] for d in storage.recent_decisions(50, ip)]
        assert actions.count("bloquear") == 1 and len(actions) <= 3, actions
    assert storage.get_state("agent") is None  # ao encerrar, o painel vê o agente parado


@pytest.mark.parametrize("minutes, text", [(5, "5 min"), (60, "1h"), (90, "1h30"), (1440, "24h"), (10080, "7 dias")])
def test_descreve_a_duracao(minutes, text):
    assert describe_minutes(minutes) == text
