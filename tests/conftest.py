"""Rede de segurança dos testes: nada sai para a internet, nenhum comando roda e o .env real não é lido"""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

REAL_POPEN, REAL_RUN = subprocess.Popen, subprocess.run  # para os poucos testes que precisam de um processo de verdade

ENV_NAMES = [
    "OPENAI_API_KEY",
    "VT_API_KEY",
    "ABUSE_IPDB_KEY",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "DISCORD_WEBHOOK",
    "MODO",
    "IPS_PROTEGIDOS",
    "BLOQUEAR_REDE_LOCAL",
    "PORTA_ISCA",
    "LOG_DO_SITE",
    "IA_MODELO",
    "IA_MAX_POR_HORA",
    "ALERTAS_NA_DEMO",
]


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

    def submit(self, function, *args, **options):
        function(*args, **options)

    def shutdown(self, **kwargs):
        pass


class MemoryLogger:
    def __init__(self):
        self.lines = []

    def log_activity(self, message, level="info"):
        self.lines.append((level, message))

    def errors(self):
        return [message for level, message in self.lines if level == "error"]


class FakeOpenAI:
    """Um servidor local no lugar da OpenAI. Guarda os pedidos e responde o que o teste definir"""

    def __init__(self):
        self.requests = []
        self.answer = {
            "justificativa": "Muitas falhas em poucos segundos.",
            "tipo_de_ataque": "força bruta",
            "acao": "bloquear",
            "minutos_de_bloqueio": 120,
            "confianca": 93,
        }
        self.failure = None  # (código HTTP, código do erro), para simular uma recusa
        self.content = None  # texto cru, para simular uma resposta fora do formato
        self.delay = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.reply({"id": "gpt-6-luna", "object": "model", "created": 0, "owned_by": "openai"})

            def do_POST(self):
                fake.requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                content = fake.content or json.dumps(fake.answer, ensure_ascii=False)
                self.reply(
                    {
                        "id": "x",
                        "object": "chat.completion",
                        "created": 0,
                        "model": "gpt-6-luna",
                        "choices": [
                            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}
                        ],
                    }
                )

            def reply(self, body):
                time.sleep(fake.delay)
                status = 200
                if fake.failure:
                    status, code = fake.failure
                    # A OpenAI repete um pedaço da chave na mensagem de erro
                    body = {"error": {"message": "Incorrect API key provided: sk-tes***sso", "type": "x", "code": code}}
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # quem perguntou pode desistir de esperar, e a conexão se fecha no meio da resposta

        self._server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def question(self, index=-1):
        """O que a IA recebeu para decidir"""
        return json.loads(self.requests[index]["messages"][-1]["content"])


@pytest.fixture
def openai(monkeypatch, isolated):
    server = FakeOpenAI()
    monkeypatch.setenv("OPENAI_BASE_URL", server.url)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-teste-secreto-nao-vazar")
    yield server
    server.close()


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
    processes = []

    def start(*command, **variables):
        # Chaves vazias têm prioridade sobre o .env, então o processo não usa as reais
        environment = {**dict.fromkeys(ENV_NAMES, ""), **os.environ, "PASTA_DADOS": str(tmp_path), **variables}
        process = REAL_POPEN(
            command,
            cwd=PROJECT,
            env=environment,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=(tmp_path / "saida.txt").open("w"),
            stderr=subprocess.STDOUT,
        )
        processes.append(process)
        return process

    yield start
    for process in processes:
        if sys.platform == "win32":
            REAL_POPEN(["taskkill", "/F", "/T", "/PID", str(process.pid)], stdout=subprocess.DEVNULL).wait()
            continue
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
    """Agente completo no modo demo, com tudo local e imediato. Sem a chave da IA, quem decide são as regras"""
    from config import Config
    from firewall import SimulatedFirewall
    from notification import NotificationSystem
    from security_agent import SecurityAgent
    from threat_intelligence import ThreatIntelligence

    config, logger = Config(), MemoryLogger()
    return SecurityAgent(
        config,
        logger,
        storage,
        SimulatedFirewall(clock),
        NotificationSystem(config, storage, logger),
        ThreatIntelligence(config, clock),
        workers=ImmediateWorkers(),
        clock=clock,
    )


ATTACKER = "203.0.113.5"


@pytest.fixture
def ddos(agent, clock):
    """Encena um ataque distribuído: todos os IPs aparecem na mesma medição, como no sensor de verdade"""
    from traffic import FloodMeter

    def run(ips, amount=5, measure="sem_pedido"):
        for event in FloodMeter(measure, clock).update(dict.fromkeys(ips, amount)):
            agent.submit({**event, "time": clock()})
        while not agent._queue.empty():
            agent.step()

    return run


@pytest.fixture
def attack(agent, clock):
    """Encena falhas de login contra o agente, uma a uma, com o relógio andando"""
    from network_monitor import parse_sshd_message

    ports = iter(range(1000, 60000))

    def run(failures=1, ip=ATTACKER, user="root", pace=1):
        for _ in range(failures):
            clock.advance(pace)
            event = parse_sshd_message(f"Failed password for {user} from {ip} port {next(ports)} ssh2")
            agent.submit({**event, "time": clock()})
            agent.step()

    return run
