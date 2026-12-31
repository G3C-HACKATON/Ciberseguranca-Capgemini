import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
from collections import Counter

import pytest

import network_monitor
from conftest import REAL_POPEN
from firewall import ProtectedIPs
from network_monitor import (
    ConnectionSensor,
    DecoySensor,
    DemoSensor,
    NetworkMonitor,
    SiteLogSensor,
    SSHLogSensor,
    parse_sshd_message,
)
from risk import assess, collect_facts
from traffic import IcmpFloodMeter, Service, SiteLog, SynFloodMeter, UdpFloodMeter

reads_other_programs = pytest.mark.skipif(sys.platform == "win32", reason="só os modos reais, do Linux, leem logs")


@pytest.mark.parametrize(
    "line, kind, user, known",
    [
        ("Failed password for root from 203.0.113.5 port 51234 ssh2", "login_falhou", "root", True),
        ("Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2", "login_falhou", "admin", False),
        ("Failed keyboard-interactive/pam for maria from 203.0.113.5 port 51234 ssh2", "login_falhou", "maria", True),
        ("Invalid user Admin from 203.0.113.5 port 51234", "conexao_recusada", "admin", False),
        ("Connection closed by invalid user test 203.0.113.5 port 51234 [preauth]", "conexao_recusada", "test", False),
        (
            "Connection closed by authenticating user root 203.0.113.5 port 51234 [preauth]",
            "conexao_recusada",
            "root",
            True,
        ),
        (
            "Disconnecting authenticating user root 203.0.113.5 port 51234: Too many authentication failures [preauth]",
            "conexao_recusada",
            "root",
            True,
        ),
        (
            "Accepted publickey for joao from 203.0.113.5 port 51234 ssh2: ED25519 SHA256:abc",
            "login_aceito",
            "joao",
            True,
        ),
    ],
)
def test_entende_as_mensagens_do_sshd(line, kind, user, known):
    event = parse_sshd_message(line)
    assert event["kind"] == kind and event["ip"] == "203.0.113.5"
    assert event["details"] == {"user": user, "known": known, "port": 51234}


def test_conta_quem_o_ssh_ja_esta_barrando():
    """Linhas reais do OpenSSH 10.6: depois das primeiras falhas, só restam as de conexão barrada"""
    lines = ["Failed password for invalid user admin from 45.33.32.156 port 58614 ssh2"] + [
        f"drop connection #0 from [45.33.32.156]:{port} on [10.0.0.5]:22 penalty: failed authentication"
        for port in range(58626, 58635)
    ]
    facts = collect_facts([{**parse_sshd_message(line), "time": n} for n, line in enumerate(lines)])
    assert facts["falhas_de_login"] == 10 and facts["usuarios_distintos"] == 1
    assert assess(facts).score == 70


@pytest.mark.parametrize(
    "reason",
    [
        "past MaxStartups",  # atinge quem chegar na hora errada, não só o atacante
        "penalty: connections without attempting authentication",  # um monitor de disponibilidade faz isso
    ],
)
def test_recusa_que_nao_e_por_login_nao_incrimina(reason):
    assert parse_sshd_message(f"drop connection #1 from [45.33.32.156]:5 on [10.0.0.5]:22 {reason}") is None


@pytest.mark.parametrize(
    "line",
    [
        "Server listening on 0.0.0.0 port 22.",
        "Received disconnect from 203.0.113.5 port 51234:11: Bye Bye [preauth]",
        "Failed password for root from servidor.exemplo port 51234 ssh2",
        "Failed none for root from 203.0.113.5 port 51234 ssh2",
        "",
    ],
)
def test_ignora_o_que_nao_interessa(line):
    assert parse_sshd_message(line) is None


@pytest.mark.parametrize(
    "line",
    [
        "Failed password for invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 51234 ssh2",
        "Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.5 port 51234 ssh2",
        "Invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 51234",
        "Connection closed by invalid user x 8.8.8.8 port 1: y 203.0.113.5 port 51234 [preauth]",
        "Connection closed by invalid user x 8.8.8.8 port 1 [preauth] 203.0.113.5 port 51234 [preauth]",
    ],
)
def test_nome_de_usuario_nao_consegue_incriminar_outro_ip(line):
    assert parse_sshd_message(line)["ip"] == "203.0.113.5"


def test_nome_livre_vira_codigo():
    event = parse_sshd_message("Invalid user minha-senha-secreta from 203.0.113.5 port 51234")
    assert event["details"]["user"].startswith("desconhecido-") and "senha" not in str(event)


def test_todas_as_cenas_da_demo_passam_pela_leitura_real(clock, monkeypatch):
    received = []
    sensor = DemoSensor(received.append, lambda ip: False, type("Log", (), {"log_activity": lambda *a: None})())
    stop = type("Stop", (), {"wait": lambda self, seconds: clock.advance(seconds)})()
    monkeypatch.setattr(network_monitor, "SiteLog", lambda: SiteLog(clock))
    monkeypatch.setattr(network_monitor, "SynFloodMeter", lambda: SynFloodMeter(clock))
    scenes = [
        sensor._distributed_flood,
        sensor._sql_injection,
        sensor._syn_flood,
        sensor._request_flood,
        sensor._typing_mistake,
        sensor._scan,
        sensor._brute_force,
        sensor._normal_login,
        sensor._user_enumeration,
        sensor._breached_account,
    ]
    for scene in scenes:
        before = len(received)
        sensor._play(scene, stop)
        assert len(received) > before, scene.__doc__
    kinds = {"login_falhou", "login_aceito", "porta_isca", "enxurrada", "injecao_sql", "syn_flood"}
    assert {event["kind"] for event in received} == kinds


def test_nao_faltam_ips_ficticios_se_a_demo_passar_o_dia_ligada():
    strangers = DemoSensor._strangers(12_000)
    assert len(set(strangers)) == 12_000
    for ip in strangers[:200]:
        assert not ipaddress.ip_address(ip).is_global and ProtectedIPs(demo=True).reason(ip) is None


def test_a_encenacao_do_ddos_so_termina_quando_todos_sao_barrados():
    """Quem já foi bloqueado para de aparecer, como na medição real, e os outros continuam atacando"""
    blocked, received = set(), []

    def block_half(event):
        received.append(event)
        if event["kind"] == "enxurrada" and len(blocked) < 8:
            blocked.add(event["ip"])

    sensor = DemoSensor(block_half, blocked.__contains__, type("Log", (), {"log_activity": lambda *a: None})())
    sensor._play(sensor._distributed_flood, type("Stop", (), {"wait": lambda self, seconds: False})())
    logins = [event for event in received if event["kind"] == "login_falhou"]
    assert len(logins) == 12 and len({event["ip"] for event in received if event["kind"] == "enxurrada"}) == 15
    received.clear()
    sensor._is_blocked = lambda ip: True
    sensor._play(sensor._distributed_flood, type("Stop", (), {"wait": lambda self, seconds: False})())
    assert received == []


def test_sensor_que_falha_e_reiniciado_sem_afetar_os_outros(monkeypatch):
    monkeypatch.setattr(network_monitor.NetworkMonitor, "RETRY_SECONDS", 0.01)
    errors, runs, recovered = [], [], threading.Event()

    class Flaky:
        name, status = "instável", ""

        def run(self, stop):
            runs.append(1)
            if len(runs) < 3:
                raise OSError("defeito")
            recovered.set()
            stop.wait()

    monitor = NetworkMonitor([Flaky()], type("Log", (), {"log_activity": lambda self, m, level: errors.append(m)})())
    monitor.start()
    assert recovered.wait(5)
    monitor.stop()
    assert len(errors) == 2


def run_sensor(sensor):
    """Roda o sensor em uma thread e devolve uma função que o encerra e confere se parou"""
    stop = threading.Event()
    thread = threading.Thread(target=sensor.run, args=(stop,))
    thread.start()

    def finish():
        stop.set()
        thread.join(10)
        assert not thread.is_alive()

    return finish


@pytest.fixture
def ssh_sensor(monkeypatch, tmp_path):
    """Sensor de SSH lendo de um programa que imita a saída do journalctl"""
    script = tmp_path / "journalctl.py"
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    monkeypatch.setattr(SSHLogSensor, "COMMAND", [sys.executable, "-u", str(script)])
    monkeypatch.setattr(SSHLogSensor, "_check_access", staticmethod(lambda: None))
    monkeypatch.setattr(SSHLogSensor, "_ssh_is_running", staticmethod(lambda: False))
    received, arrived = [], threading.Semaphore(0)
    sensor = SSHLogSensor(lambda event: (received.append(event), arrived.release()))

    def write(*lines, then="import time; time.sleep(60)"):
        script.write_text(f"print({chr(10).join(lines)!r})\n{then}\n", encoding="utf-8")

    return sensor, write, received, arrived


def journal(message):
    return json.dumps({"MESSAGE": message, "__REALTIME_TIMESTAMP": "1800000000500000"})


@reads_other_programs
def test_le_o_log_do_sistema_ate_mandarem_parar(ssh_sensor):
    sensor, write, received, arrived = ssh_sensor
    line = "Failed password for root from 203.0.113.5 port 51234 ssh2"
    write(journal("Server listening on :: port 22."), journal(line), journal(list(line.encode())))
    finish = run_sensor(sensor)
    assert arrived.acquire(timeout=10) and arrived.acquire(timeout=10)
    finish()
    assert [event["time"] for event in received] == [1800000000.5] * 2
    assert sensor.status == "ativo"


@reads_other_programs
def test_linha_estranha_no_log_nao_interrompe_a_leitura(ssh_sensor):
    sensor, write, received, arrived = ssh_sensor
    write(
        "",
        "isto não é JSON",
        "{}",
        "[]",
        journal(None),
        journal(["a", "b"]),
        journal([999]),
        journal({}),
        journal("Failed password for root from 203.0.113.5 port 51234 ssh2"),
    )
    finish = run_sensor(sensor)
    assert arrived.acquire(timeout=10)
    finish()
    assert len(received) == 1


@reads_other_programs
def test_leitura_interrompida_vira_erro_para_ser_reiniciada(ssh_sensor):
    sensor, write, *_ = ssh_sensor
    write(then="")
    with pytest.raises(RuntimeError, match="terminou"):
        sensor.run(threading.Event())


@reads_other_programs
def test_falha_na_leitura_nao_deixa_o_leitor_do_log_aberto(ssh_sensor, monkeypatch):
    """O sensor tenta de novo a cada dez segundos: um leitor esquecido por vez se acumularia sem fim"""
    sensor, write, *_ = ssh_sensor
    write("uma linha")
    readers = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: readers.append(REAL_POPEN(*a, **k)) or readers[-1])
    monkeypatch.setattr(sensor, "_read", lambda lines: 1 / 0)
    try:
        with pytest.raises(ZeroDivisionError):
            sensor.run(threading.Event())
        assert readers[0].poll() is not None, "o leitor continuou rodando"
    finally:
        readers[0].kill()


def nobody(ip):
    """De nenhum IP se espera muito volume"""
    return False


INJECTION = '45.33.32.156 - - [23/Dec/2026:10:00:00 -0300] "GET /?id=1+UNION+SELECT+1,2 HTTP/1.1" 200 5 "-" "x"\n'


@reads_other_programs
def test_acompanha_o_log_do_site_mesmo_quando_o_arquivo_e_trocado(monkeypatch, tmp_path):
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    monkeypatch.setattr(SiteLogSensor, "RECHECK_SECONDS", 0.05)
    log, received, arrived = tmp_path / "access.log", [], threading.Semaphore(0)
    sensor = SiteLogSensor(lambda event: (received.append(event), arrived.release()), nobody, [str(log)])
    monitor = NetworkMonitor([sensor], type("Log", (), {"log_activity": lambda *a: None})())

    def wait_until(condition):
        for _ in range(250):
            if condition():
                return
            threading.Event().wait(0.02)
        raise AssertionError(sensor.status)

    def write_until_seen():
        """Repete a linha porque o leitor leva um instante para abrir o arquivo"""
        for _ in range(50):
            with log.open("a") as file:
                file.write(INJECTION)
            if arrived.acquire(timeout=0.1):
                return
        raise AssertionError("a linha não chegou")

    monitor.start()
    wait_until(lambda: sensor.status == "nenhum encontrado, aguardando")
    log.write_text(INJECTION * 100)  # um site instalado depois, já com histórico
    wait_until(lambda: sensor.status == "ativo")
    write_until_seen()
    assert len(received) < 50, "o histórico não deveria contar"
    log.rename(tmp_path / "access.log.1")
    write_until_seen()
    monitor.stop()
    assert {event["ip"] for event in received} == {"45.33.32.156"}


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="o root lê qualquer arquivo")
def test_explica_quando_falta_permissao_para_ler_o_log_do_site(tmp_path):
    log = tmp_path / "access.log"
    log.touch(mode=0o000)
    sensor = SiteLogSensor(print, nobody, [str(tmp_path / "outro.log"), str(log)])
    stop = threading.Event()
    stop.set()
    sensor.run(stop)
    assert sensor.status == f"sem acesso a {log}"


@pytest.mark.skipif(sys.platform != "linux", reason="lê /proc/net/tcp")
def test_percebe_uma_enxurrada_de_conexoes_de_verdade(monkeypatch):
    received, measured = [], threading.Semaphore(0)

    def update(self, services):
        measured.release()
        return Counter({"127.0.0.9": 3})

    monkeypatch.setattr(network_monitor.IdleMeter, "update", update)
    monkeypatch.setattr(network_monitor, "read_udp_datagrams", lambda: 0)
    monkeypatch.setattr(network_monitor, "read_icmp_messages", lambda: 0)
    sensor = ConnectionSensor(received.append, nobody)
    with socket.create_server(("127.0.0.1", 0), backlog=200) as server:
        address = server.getsockname()
        visits = [socket.create_connection(address, 5, source_address=("127.0.0.2", 0)) for _ in range(160)]
        finish = run_sensor(sensor)
        assert measured.acquire(timeout=5) and measured.acquire(timeout=5)
        finish()
        for visitor in visits:
            visitor.close()
    assert [(event["ip"], event["details"]) for event in received] == [
        ("127.0.0.2", {"measure": "conexoes", "amount": 160, "ips": 1}),
        ("127.0.0.9", {"measure": "sem_pedido", "amount": 3, "ips": 1}),
    ]
    assert "time" in received[0] and sensor.status == f"serviço lotado na porta {address[1]}"


@pytest.mark.parametrize(
    "program, status", [("/usr/sbin/ss", "ativo"), (None, "parcial: sem o programa ss, não percebe um DDoS")]
)
def test_avisa_se_nao_consegue_perceber_um_ddos(monkeypatch, program, status):
    stop = threading.Event()
    monkeypatch.setattr(stop, "wait", lambda timeout: stop.set())
    monkeypatch.setattr("shutil.which", lambda name, path: program)
    monkeypatch.setattr(network_monitor, "read_services", dict)
    monkeypatch.setattr(network_monitor, "read_udp_datagrams", lambda: 0)
    monkeypatch.setattr(network_monitor, "read_icmp_messages", lambda: 0)
    sensor = ConnectionSensor(print, nobody)
    sensor.run(stop)
    assert sensor.status == status


@pytest.mark.parametrize("waiting, kinds", [(0, ["syn_flood"]), (200, [])])
def test_syn_flood_nao_se_confunde_com_um_servico_lotado(monkeypatch, clock, waiting, kinds):
    """Com o serviço lotado, a fila dos pedidos incompletos também pode encher"""
    received, stop, counters = [], threading.Event(), [(9000, 0), (0, 0)]
    monkeypatch.setattr(stop, "wait", lambda seconds: clock.advance(1) or counters or stop.set())
    monkeypatch.setattr(network_monitor, "read_services", lambda: {80: Service(waiting=waiting)})
    monkeypatch.setattr(network_monitor, "read_syn_overflow", lambda: counters.pop())
    monkeypatch.setattr(network_monitor, "read_udp_datagrams", lambda: 0)
    monkeypatch.setattr(network_monitor, "read_icmp_messages", lambda: 0)
    monkeypatch.setattr(network_monitor, "SynFloodMeter", lambda: SynFloodMeter(clock))
    monkeypatch.setattr(network_monitor, "UdpFloodMeter", lambda: UdpFloodMeter(clock))
    monkeypatch.setattr(network_monitor, "IcmpFloodMeter", lambda: IcmpFloodMeter(clock))
    monkeypatch.setattr(network_monitor.IdleMeter, "update", lambda self, services: Counter())
    ConnectionSensor(received.append, nobody).run(stop)
    assert [event["kind"] for event in received] == kinds and not counters


@pytest.fixture
def decoy():
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    received, arrived = [], threading.Semaphore(0)
    sensor = DecoySensor(lambda event: (received.append(event), arrived.release()), port)
    finish = run_sensor(sensor)
    for _ in range(100):
        if sensor.status.startswith("ativo"):
            break
        threading.Event().wait(0.02)
    yield port, received, arrived
    finish()


@pytest.mark.parametrize(
    "data, protocol",
    [
        (b"SSH-2.0-Go\r\n", "ssh"),
        (b"GET / HTTP/1.1\r\n", "http"),
        (b"\x16\x03\x01\x02", "tls"),
        (b"\x00\xff lixo", "outro"),
        (b"", "nenhum"),
    ],
)
def test_porta_isca_registra_a_visita(decoy, data, protocol):
    port, received, arrived = decoy
    with socket.create_connection(("127.0.0.1", port), timeout=5) as visitor:
        assert visitor.recv(64).startswith(b"SSH-2.0")
        visitor.sendall(data)
        visitor.shutdown(socket.SHUT_WR)
        assert arrived.acquire(timeout=5)
    assert received[0]["ip"] == "127.0.0.1" and received[0]["details"] == {"protocol": protocol}


def test_porta_isca_registra_quem_desiste_na_hora(decoy):
    """Varreduras costumam cortar a conexão assim que ela se completa, antes de qualquer resposta"""
    port, received, arrived = decoy
    for _ in range(5):
        visitor = socket.create_connection(("127.0.0.1", port), timeout=5)
        visitor.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # fecha com RST
        visitor.close()
    for _ in range(5):
        assert arrived.acquire(timeout=5)
    assert {event["ip"] for event in received} == {"127.0.0.1"}


def test_porta_isca_aguenta_enxurrada(decoy):
    """Visitantes calados ocupam todas as vagas; os seguintes são registrados do mesmo jeito"""
    port, received, arrived = decoy
    visitors = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(DecoySensor.MAX_VISITORS + 20)]
    for _ in range(20):
        assert arrived.acquire(timeout=5)
    for visitor in visitors:
        visitor.close()
    for _ in range(DecoySensor.MAX_VISITORS):
        assert arrived.acquire(timeout=5)
    assert len(received) == len(visitors)


def test_porta_ocupada_e_avisada():
    with socket.create_server(("", 0), family=socket.AF_INET6, dualstack_ipv6=True) as busy, pytest.raises(OSError):
        DecoySensor(print, busy.getsockname()[1]).run(threading.Event())
