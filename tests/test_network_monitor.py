import threading

import pytest

import network_monitor
from network_monitor import DemoSensor, NetworkMonitor, parse_sshd_message


@pytest.mark.parametrize("line, kind, user, known", [
    ("Failed password for root from 203.0.113.5 port 51234 ssh2", "login_falhou", "root", True),
    ("Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2", "login_falhou", "admin", False),
    ("Failed keyboard-interactive/pam for maria from 203.0.113.5 port 51234 ssh2", "login_falhou", "maria", True),
    ("Invalid user Admin from 203.0.113.5 port 51234", "conexao_recusada", "admin", False),
    ("Connection closed by invalid user test 203.0.113.5 port 51234 [preauth]", "conexao_recusada", "test", False),
    ("Connection closed by authenticating user root 203.0.113.5 port 51234 [preauth]", "conexao_recusada", "root", True),
    ("Disconnecting authenticating user root 203.0.113.5 port 51234: Too many authentication failures [preauth]",
     "conexao_recusada", "root", True),
    ("Accepted publickey for joao from 203.0.113.5 port 51234 ssh2: ED25519 SHA256:abc", "login_aceito", "joao", True),
])
def test_entende_as_mensagens_do_sshd(line, kind, user, known):
    event = parse_sshd_message(line)
    assert event["kind"] == kind and event["ip"] == "203.0.113.5"
    assert event["details"] == {"user": user, "known": known, "port": 51234}


@pytest.mark.parametrize("line", [
    "Server listening on 0.0.0.0 port 22.",
    "Received disconnect from 203.0.113.5 port 51234:11: Bye Bye [preauth]",
    "Failed password for root from servidor.exemplo port 51234 ssh2",
    "Failed none for root from 203.0.113.5 port 51234 ssh2",
    "",
])
def test_ignora_o_que_nao_interessa(line):
    assert parse_sshd_message(line) is None


@pytest.mark.parametrize("line", [
    "Failed password for invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 51234 ssh2",
    "Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.5 port 51234 ssh2",
    "Invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 51234",
    "Connection closed by invalid user x 8.8.8.8 port 1: y 203.0.113.5 port 51234 [preauth]",
    "Connection closed by invalid user x 8.8.8.8 port 1 [preauth] 203.0.113.5 port 51234 [preauth]",
])
def test_nome_de_usuario_nao_consegue_incriminar_outro_ip(line):
    assert parse_sshd_message(line)["ip"] == "203.0.113.5"


def test_nome_livre_vira_codigo():
    event = parse_sshd_message("Invalid user minha-senha-secreta from 203.0.113.5 port 51234")
    assert event["details"]["user"].startswith("desconhecido-") and "senha" not in str(event)


def test_todas_as_cenas_da_demo_passam_pela_leitura_real(monkeypatch):
    received = []
    sensor = DemoSensor(received.append, lambda ip: False, type("Log", (), {"log_activity": lambda *a: None})())
    stop = type("Stop", (), {"wait": lambda self, seconds: False})()
    scenes = [sensor._typing_mistake, sensor._scan, sensor._brute_force, sensor._normal_login,
              sensor._user_enumeration, sensor._breached_account]
    for scene in scenes:
        before = len(received)
        sensor._play(scene, stop)
        assert len(received) > before, scene.__doc__
    assert {event["kind"] for event in received} == {"login_falhou", "login_aceito", "porta_isca"}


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
