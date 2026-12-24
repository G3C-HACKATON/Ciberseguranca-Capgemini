"""Rede de segurança dos testes: nada sai para a internet, nenhum comando roda e o .env real não é lido"""
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

REAL_POPEN = subprocess.Popen  # para os poucos testes que precisam de um processo de verdade

ENV_NAMES = ["OPENAI_API_KEY", "VT_API_KEY", "ABUSE_IPDB_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
             "DISCORD_WEBHOOK", "MODO", "IPS_PROTEGIDOS", "BLOQUEAR_REDE_LOCAL", "PORTA_ISCA"]


class Clock:
    """Relógio controlado pelo teste, para não esperar prazos de verdade"""

    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class ImmediateWorkers:
    """Decide na hora, na mesma thread, para o teste ser previsível"""

    def submit(self, function, *args):
        function(*args)

    def shutdown(self, **kwargs):
        pass


class MemoryLogger:
    def __init__(self):
        self.lines = []

    def log_activity(self, message, level="info"):
        self.lines.append((level, message))

    def errors(self):
        return [message for level, message in self.lines if level == "error"]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    import config
    monkeypatch.setenv("PASTA_DADOS", str(tmp_path))
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "load_dotenv", lambda *args, **kwargs: None)

    real_connect = socket.socket.connect

    def only_local(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"o teste tentou acessar a rede: {address}")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", only_local)


@pytest.fixture(autouse=True)
def commands(monkeypatch):
    """Registra e recusa qualquer comando de sistema"""
    calls = []

    def refuse(command, *args, **kwargs):
        calls.append(command)
        raise AssertionError(f"o teste tentou executar um comando: {command}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    return calls


@pytest.fixture
def launch(tmp_path):
    """Inicia processos de verdade. Ao fim do teste, encerra cada um com tudo o que ele tiver aberto"""
    # Chaves vazias têm prioridade sobre o .env, então o processo não usa as reais
    environment = {**os.environ, **dict.fromkeys(ENV_NAMES, ""), "PASTA_DADOS": str(tmp_path)}
    processes = []

    def start(*command, **variables):
        process = REAL_POPEN(command, cwd=PROJECT, env={**environment, **variables}, start_new_session=True,
                             stdout=(tmp_path / "saida.txt").open("w"), stderr=subprocess.STDOUT)
        processes.append(process)
        return process
    yield start
    for process in processes:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def storage(tmp_path, clock):
    from storage import Storage
    database = Storage(tmp_path / "teste.db", clock)
    yield database
    database.close()


@pytest.fixture
def agent(storage, clock):
    """Agente completo no modo demo, com tudo local e imediato"""
    from config import Config
    from firewall import SimulatedFirewall
    from notification import NotificationSystem
    from security_agent import SecurityAgent
    config, logger = Config(), MemoryLogger()
    return SecurityAgent(config, logger, storage, SimulatedFirewall(clock), NotificationSystem(config, storage, logger),
                         workers=ImmediateWorkers(), clock=clock)
