import os
import signal
import socket
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import REAL_POPEN
from storage import Storage

PROJECT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="usa sinais do Linux")


def wait_for(condition, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.1)
    return False


def start(tmp_path, *args, **env):
    # Chaves vazias têm prioridade sobre o .env, então o processo não usa as reais
    blank = dict.fromkeys(["OPENAI_API_KEY", "VT_API_KEY", "ABUSE_IPDB_KEY", "TELEGRAM_BOT_TOKEN", "DISCORD_WEBHOOK"], "")
    return REAL_POPEN([sys.executable, "run_agent.py", *args], cwd=PROJECT,
                      env={**os.environ, **blank, "PASTA_DADOS": str(tmp_path), "MODO": "demo", **env})


def test_vive_sozinho_e_encerra_limpo(tmp_path):
    process = start(tmp_path)
    storage = Storage(tmp_path / "dados" / "demo.db")
    try:
        assert wait_for(lambda: storage.get_state("agent"))
        assert storage.get_state("agent")["sensors"] == {"encenação": "ativo"}
        process.send_signal(signal.SIGTERM)
        assert process.wait(10) == 0
        assert storage.get_state("agent") is None
    finally:
        process.kill()
        storage.close()


def test_abre_e_fecha_o_painel_junto(tmp_path):
    process = start(tmp_path, "--painel", STREAMLIT_SERVER_PORT="8597", STREAMLIT_SERVER_HEADLESS="true")

    def healthy():
        try:
            return urllib.request.urlopen("http://127.0.0.1:8597/_stcore/health", timeout=1).read() == b"ok"
        except OSError:
            return False
    try:
        assert wait_for(healthy)
        process.send_signal(signal.SIGTERM)
        assert process.wait(10) == 0
        assert wait_for(lambda: not healthy(), 5)
    finally:
        process.kill()


def test_conexao_real_na_porta_isca_vira_decisao(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    process = start(tmp_path, MODO="observar", PORTA_ISCA=str(port))
    storage = Storage(tmp_path / "dados" / "observar.db")
    try:
        assert wait_for(lambda: "na porta" in ((storage.get_state("agent") or {}).get("sensors", {}).get("porta-isca", "")))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as visitor:
            visitor.sendall(b"GET / HTTP/1.1\r\n\r\n")
        assert wait_for(storage.recent_decisions)
        decision = storage.recent_decisions()[0]
        assert decision["ip"] == "127.0.0.1" and decision["action"] == "monitorar"
        assert decision["reasons"] == ["1 contato na porta-isca"]
        process.send_signal(signal.SIGTERM)
        assert process.wait(10) == 0
    finally:
        process.kill()
        storage.close()


def test_configuracao_invalida_nao_inicia(tmp_path):
    assert start(tmp_path, MODO="turbo").wait(10) == 1
