"""Rede de segurança dos testes: nada sai para a internet, nenhum comando roda e o .env real não é lido"""
import socket
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ENV_NAMES = ["OPENAI_API_KEY", "VT_API_KEY", "ABUSE_IPDB_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
             "DISCORD_WEBHOOK"]


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    import config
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
