import os
import signal
import socket
import sys
import time
import urllib.request

import pytest

import run_agent
from firewall import FirewallError
from storage import Storage

linux_only = pytest.mark.skipif(sys.platform == "win32", reason="usa os modos reais ou sinais do Linux")


def wait_for(condition, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.1)
    return False


def panel_answers(port):
    try:
        return urllib.request.urlopen(f"http://127.0.0.1:{port}/_stcore/health", timeout=1).read() == b"ok"
    except OSError:
        return False


@pytest.fixture
def start(launch):
    return lambda *args, **variables: launch(sys.executable, "run_agent.py", *args, **variables)


def test_a_demonstracao_inteira_com_o_painel(start, tmp_path):
    """Tudo o que o README manda fazer primeiro. No Windows, é o único modo que existe"""
    process = start("--painel", STREAMLIT_SERVER_PORT="8598", STREAMLIT_SERVER_HEADLESS="true")
    storage = Storage(tmp_path / "dados" / "demo.db")
    assert wait_for(lambda: panel_answers(8598))
    assert wait_for(lambda: len(storage.active_blocks()) >= 15), "o DDoS encenado deveria ter sido barrado"
    assert process.poll() is None and "Traceback" not in (tmp_path / "saida.txt").read_text()
    storage.close()


@linux_only
def test_vive_sozinho_e_encerra_limpo(start, tmp_path):
    process = start()
    storage = Storage(tmp_path / "dados" / "demo.db")
    assert wait_for(lambda: storage.get_state("agent"))
    assert storage.get_state("agent")["sensors"] == {"encenação": "ativo"}
    for _ in range(300):  # pedidos repetidos, como um Ctrl+C impaciente, já travaram o agente
        process.send_signal(signal.SIGTERM)
    assert process.wait(10) == 0
    assert storage.get_state("agent") is None
    storage.close()


@linux_only
def test_abre_e_fecha_o_painel_junto(start, tmp_path):
    """Como na primeira vez de quem nunca usou o Streamlit, que costuma parar para pedir um e-mail"""
    address, browser = tmp_path / "endereco.txt", tmp_path / "xdg-open"
    browser.write_text(f'#!/bin/sh\necho "$1" > "{address}"\n')
    browser.chmod(0o755)
    process = start(
        "--painel",
        STREAMLIT_SERVER_PORT="8597",
        HOME=str(tmp_path),
        DISPLAY=":99",
        PATH=f"{tmp_path}:{os.environ['PATH']}",
    )
    assert wait_for(lambda: panel_answers(8597))
    assert wait_for(address.exists) and address.read_text() == "http://localhost:8597\n"
    process.send_signal(signal.SIGTERM)
    assert process.wait(10) == 0
    assert wait_for(lambda: not panel_answers(8597), 5)


@linux_only
def test_conexao_real_na_porta_isca_vira_decisao_da_ia(openai, start, tmp_path):
    """Processo, sensor, IA e travas de verdade. Só a OpenAI é de imitação"""
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    process = start(MODO="observar", PORTA_ISCA=str(port))
    storage = Storage(tmp_path / "dados" / "observar.db")
    assert wait_for(lambda: "na porta" in ((storage.get_state("agent") or {}).get("sensors", {}).get("porta-isca", "")))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as visitor:
        visitor.sendall(b"GET / HTTP/1.1\r\n\r\n")
    assert wait_for(storage.recent_decisions)
    decision = storage.recent_decisions()[0]
    assert decision["ip"] == "127.0.0.1" and decision["reasons"] == ["1 contato na porta-isca"]
    assert openai.question()["fatos"]["protocolos_na_porta_isca"] == ["http"]
    assert decision["author"] == "ia" and decision["action"] == "monitorar"
    assert "própria máquina" in decision["adjustment"]  # a IA mandou bloquear, mas a trava impediu
    assert storage.get_state("agent")["ai_problem"] is None
    process.send_signal(signal.SIGTERM)
    assert process.wait(10) == 0
    storage.close()


@linux_only
def test_ataques_no_log_do_site_viram_decisoes_da_ia(openai, start, tmp_path):
    log, cdn = tmp_path / "access.log", "104.16.0.9"
    log.touch()
    process = start(MODO="observar", PORTA_ISCA="0", LOG_DO_SITE=str(log), IPS_PROTEGIDOS="104.16.0.0/16")
    storage = Storage(tmp_path / "dados" / "observar.db")
    assert wait_for(lambda: (storage.get_state("agent") or {}).get("sensors", {}).get("log do site") == "ativo")
    sensors = storage.get_state("agent")["sensors"]
    assert sensors["conexões abertas"] == "ativo" and "porta-isca" not in sensors
    time.sleep(0.3)  # o leitor leva um instante para abrir o arquivo
    with log.open("a") as file:
        file.write(
            '45.33.32.156 - - [x] "GET /?id=1+UNION+SELECT+senha,1+FROM+tabela_secreta HTTP/1.1" 200 5 "-" "x"\n' * 3
        )
    assert wait_for(storage.recent_decisions)
    decision = storage.recent_decisions()[0]
    assert decision["author"] == "ia" and decision["action"] == "monitorar"
    assert "SQL" in decision["adjustment"]
    assert openai.question()["fatos"]["tecnicas_de_injecao_de_sql"] == ["união de consultas"]
    assert "secreta" not in str(openai.requests), "nada do que o atacante escreve vai para a IA"
    assert not storage.active_block("45.33.32.156")

    with log.open("a") as file:
        file.write(f'{cdn} - - [x] "GET / HTTP/1.1" 200 5 "-" "x"\n' * 3000)
        file.write('45.33.32.157 - - [x] "GET / HTTP/1.1" 200 5 "-" "x"\n' * 3000)
    assert wait_for(lambda: storage.active_block("45.33.32.157"))
    assert not storage.events_for(cdn, 0), "o volume de quem está na lista é esperado"
    process.send_signal(signal.SIGTERM)
    assert process.wait(10) == 0
    storage.close()


def test_testar_chaves_usa_cada_servico_uma_vez(openai, start, tmp_path):
    assert start("--testar-chaves").wait(20) == 0
    output = (tmp_path / "saida.txt").read_text()
    assert "IA (gpt-6-luna): ok, decidiu bloquear" in output and "VirusTotal: chave não configurada" in output
    assert len(openai.requests) == 1


@pytest.mark.parametrize(
    "args, mode, message",
    [
        ([], "turbo", "MODO deve ser um destes"),
        # Sem a permissão de rede, é melhor não iniciar do que fingir que protege
        pytest.param([], "proteger", "O firewall não pôde ser usado", marks=linux_only),
        (["--limpar-firewall"], "demo", "O firewall não pôde ser usado"),
    ],
)
def test_explica_por_que_nao_pode_iniciar(start, tmp_path, args, mode, message):
    assert start(*args, MODO=mode).wait(20) == 1
    output = (tmp_path / "saida.txt").read_text()
    assert message in output and "Traceback" not in output


@linux_only
def test_nunca_protege_como_root(monkeypatch):
    monkeypatch.setenv("MODO", "proteger")
    monkeypatch.setattr("os.geteuid", lambda: 0)
    with pytest.raises(SystemExit, match="não deve rodar como root"):
        run_agent.start(with_panel=False)


def test_limpeza_sem_permissao_nao_mexe_no_banco(monkeypatch, tmp_path):
    """Senão o painel diria que o IP foi liberado enquanto o firewall ainda o bloqueia"""
    storage = Storage(tmp_path / "dados" / "proteger.db")
    storage.add_block("45.33.32.156", 100, "ativo", "regras", "teste")

    def refuse(self):
        raise FirewallError("falta a permissão de rede (CAP_NET_ADMIN)")

    monkeypatch.setattr(run_agent.NftFirewall, "clear", refuse)
    with pytest.raises(FirewallError):
        run_agent.clear_firewall()
    assert storage.active_block("45.33.32.156")
    storage.close()
