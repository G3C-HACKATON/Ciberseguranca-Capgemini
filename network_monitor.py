"""Sensores: transformam o que acontece na máquina em eventos para o agente"""

import hashlib
import json
import os
import random
import re
import select
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from firewall import DEMO_NETWORKS, normalize_ip
from logger import SecurityLogger
from risk import COMMON_TARGETS

Emit = Callable[[dict[str, Any]], None]  # como o sensor entrega cada evento ao agente
Scene = Iterator[tuple[float, str | dict[str, Any]]]  # segundos de espera e a linha de log ou o evento que vem depois

_ADDRESS = r"(?P<ip>\S+) port (?P<port>\d+)"
_FAILED = r"Failed (?:password|keyboard-interactive/pam)"
_CLOSED = r"(?:Connection closed by|Connection reset by|Disconnected from|Disconnecting)"

# O nome de usuário é escolhido pelo atacante e pode imitar o resto da linha, como em
# "x from 8.8.8.8 port 1". Por isso a linha inteira precisa casar e, quando a conta não existe,
# ".*" avança até o último endereço, que é o verdadeiro.
_SSHD_PATTERNS = [
    (kind, known, re.compile(pattern))
    for kind, known, pattern in (
        # (evento, a conta existe na máquina?, formato)
        ("login_falhou", False, rf"{_FAILED} for invalid user (?P<user>.*) from {_ADDRESS} ssh2"),
        ("login_falhou", True, rf"{_FAILED} for (?P<user>\S+) from {_ADDRESS} ssh2"),
        ("conexao_recusada", False, rf"Invalid user (?P<user>.*) from {_ADDRESS}"),
        ("conexao_recusada", False, rf"{_CLOSED} invalid user (?P<user>.*) {_ADDRESS}(?:: [^:]*)? \[preauth\]"),
        ("conexao_recusada", True, rf"{_CLOSED} authenticating user (?P<user>\S+) {_ADDRESS}(?:: [^:]*)? \[preauth\]"),
        ("login_aceito", True, rf"Accepted \S+ for (?P<user>\S+) from {_ADDRESS} ssh2(?:: .*)?"),
    )
]

# Desde a versão 9.8, o OpenSSH recusa por um tempo quem falha demais e só registra esta linha.
# Sem ela, a parte mais insistente de um ataque passaria despercebida. Punições por outros motivos
# ficam de fora: também atingem quem só verifica se o servidor está no ar.
_SSHD_PENALTY = re.compile(
    r"drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \S+ "
    r"penalty: (?:failed authentication|attempted authentication by invalid user)"
)


def _label_user(user: str, known: bool) -> str:
    """Contas reais e alvos comuns aparecem pelo nome. O resto é texto livre do atacante e vira um código"""
    if known:
        return user[:32]
    if user.lower() in COMMON_TARGETS:
        return user.lower()
    return "desconhecido-" + hashlib.sha256(user.encode()).hexdigest()[:6]


def _ssh_event(kind: str, match: re.Match[str], user: str | None, known: bool | None) -> dict[str, Any] | None:
    try:
        ip = normalize_ip(match["ip"])
    except ValueError:
        return None
    return {
        "source": "ssh",
        "ip": ip,
        "kind": kind,
        "details": {"user": user, "known": known, "port": int(match["port"])},
    }


def parse_sshd_message(message: str) -> dict[str, Any] | None:
    """Converte uma linha de log do sshd em evento, ou devolve None se ela não interessa"""
    for kind, known, pattern in _SSHD_PATTERNS:
        if match := pattern.fullmatch(message):
            return _ssh_event(kind, match, _label_user(match["user"], known), known)
    if match := _SSHD_PENALTY.fullmatch(message):
        return _ssh_event("conexao_recusada", match, None, None)
    return None


def decoy_event(ip: str, protocol: str) -> dict[str, Any]:
    return {"source": "porta-isca", "ip": normalize_ip(ip), "kind": "porta_isca", "details": {"protocol": protocol}}


def _guess_protocol(data: bytes) -> str:
    """Classifica o que o visitante tentou falar, sem guardar o conteúdo"""
    if not data:
        return "nenhum"
    if data.startswith(b"SSH-"):
        return "ssh"
    if data.startswith(b"\x16\x03"):
        return "tls"
    if data.split(b" ")[0] in (b"GET", b"POST", b"HEAD", b"PUT", b"OPTIONS", b"CONNECT"):
        return "http"
    return "outro"


class SSHLogSensor:
    """Acompanha as tentativas de login pelo log do servidor SSH"""

    name = "log do SSH"
    UNITS = ("sshd.service", "ssh.service", "sshd@*.service", "ssh@*.service")
    COMMAND = (
        "journalctl",
        "--follow",
        "--lines=0",
        "--output=json",
        "--output-fields=MESSAGE",
        *(f"--unit={unit}" for unit in UNITS),
    )

    def __init__(self, emit: Emit) -> None:
        self.status = "iniciando"
        self._emit = emit

    def run(self, stop: threading.Event) -> None:
        self._check_access()
        # Em sessão própria, um Ctrl+C no terminal não encerra a leitura antes do agente
        process = subprocess.Popen(
            self.COMMAND, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True
        )
        assert process.stdout  # com stdout=PIPE, sempre existe
        try:
            self.status = "ativo" if self._ssh_is_running() else "SSH desligado nesta máquina, aguardando"
            pending = b""
            while not stop.is_set():
                if not select.select([process.stdout], [], [], 1)[0]:
                    continue
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    raise RuntimeError("a leitura do log do sistema terminou")
                *lines, pending = (pending + data).split(b"\n")
                for line in lines:
                    self._read_line(line)
        finally:
            process.kill()
            process.wait()
            process.stdout.close()

    @staticmethod
    def _check_access() -> None:
        # Todo sistema tem mensagens do processo 1. Se nada aparece, falta permissão
        command = ["journalctl", "--lines=1", "--output=cat", "--quiet", "_PID=1"]
        sample = subprocess.run(command, capture_output=True, timeout=30, check=False)
        if not sample.stdout.strip():
            raise RuntimeError("sem permissão para ler o log do sistema (grupo systemd-journal)")

    @staticmethod
    def _ssh_is_running() -> bool:
        command = ["systemctl", "is-active", "sshd.service", "ssh.service", "sshd.socket", "ssh.socket"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        return "active" in result.stdout.split()

    def _read_line(self, line: bytes) -> None:
        try:
            entry = json.loads(line)
            message = entry["MESSAGE"] or ""
            if isinstance(message, list):  # o journal entrega como bytes o texto que não é UTF-8
                message = bytes(message).decode("utf-8", errors="replace")
            event = parse_sshd_message(message)
            moment = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            return  # uma linha estranha não pode interromper a vigilância
        if event:
            self.status = "ativo"
            self._emit({**event, "time": moment})


class DecoySensor:
    """Porta-isca: um serviço falso que ninguém legítimo tem motivo para procurar.

    Só envia uma saudação, espera a reação e desliga. Como a conexão TCP precisa se completar,
    o visitante não consegue se passar por outro IP.
    """

    name = "porta-isca"
    BANNER = b"SSH-2.0-OpenSSH_9.6\r\n"
    MAX_VISITORS = 50
    PATIENCE = 3

    def __init__(self, emit: Emit, port: int) -> None:
        self.status = "iniciando"
        self._emit = emit
        self._port = port
        self._slots = threading.Semaphore(self.MAX_VISITORS)

    def run(self, stop: threading.Event) -> None:
        dual_stack = socket.has_dualstack_ipv6()
        family = socket.AF_INET6 if dual_stack else socket.AF_INET
        with (
            socket.create_server(("", self._port), family=family, dualstack_ipv6=dual_stack) as server,
            ThreadPoolExecutor(self.MAX_VISITORS, thread_name_prefix="isca") as pool,
        ):
            server.settimeout(1)
            self.status = f"ativo na porta {self._port}"
            while not stop.is_set():
                try:
                    connection, address = server.accept()
                except TimeoutError:
                    continue
                if self._slots.acquire(blocking=False):
                    pool.submit(self._receive, connection, address[0])
                else:  # numa enxurrada, registra a visita sem gastar tempo com ela
                    connection.close()
                    self._report(address[0], "nenhum")

    def _receive(self, connection: socket.socket, ip: str) -> None:
        data = b""
        try:
            with connection:
                connection.settimeout(self.PATIENCE)
                connection.sendall(self.BANNER)
                data = connection.recv(64)
        except OSError:
            pass  # desligar sem responder também é uma visita
        finally:
            self._slots.release()
        self._report(ip, _guess_protocol(data))

    def _report(self, ip: str, protocol: str) -> None:
        self._emit({**decoy_event(ip, protocol), "time": time.time()})


class DemoSensor:
    """Encena ataques. Só a entrada é falsa: as linhas passam pela mesma leitura e decisão do modo real"""

    name = "encenação"
    PAUSE = 8

    def __init__(self, emit: Emit, is_blocked: Callable[[str], bool], logger: SecurityLogger) -> None:
        self.status = "iniciando"
        self._emit = emit
        self._is_blocked = is_blocked
        self._logger = logger

    def run(self, stop: threading.Event) -> None:
        self.status = "ativo"
        scenes = [
            self._typing_mistake,
            self._scan,
            self._brute_force,
            self._normal_login,
            self._user_enumeration,
            self._breached_account,
        ]
        while not stop.is_set():
            for scene in scenes:
                self._play(scene, stop)
                if stop.wait(self.PAUSE):
                    return
            random.shuffle(scenes)

    def _play(self, scene: Callable[[str], Scene], stop: threading.Event) -> None:
        ip = str(random.choice(DEMO_NETWORKS)[random.randint(1, 254)])
        self._logger.log_activity(f"🎬 Encenação: {scene.__doc__} ({ip})")
        for delay, content in scene(ip):
            if stop.wait(delay):
                return
            if self._is_blocked(ip):
                self._logger.log_activity(f"🎬 {ip} foi barrado no meio da encenação", "success")
                return
            event = parse_sshd_message(content) if isinstance(content, str) else content
            assert event, f"o sensor de SSH não reconheceria esta linha: {content}"
            self._emit({**event, "time": time.time()})

    @staticmethod
    def _port() -> int:
        return random.randint(32768, 60999)

    def _typing_mistake(self, ip: str) -> Scene:
        """alguém erra a própria senha e depois acerta"""
        port = self._port()
        for _ in range(3):
            yield random.uniform(4, 7), f"Failed password for maria from {ip} port {port} ssh2"
        yield 6, f"Accepted password for maria from {ip} port {port} ssh2"

    def _normal_login(self, ip: str) -> Scene:
        """login normal com chave"""
        yield 1, f"Accepted publickey for joao from {ip} port {self._port()} ssh2: ED25519 SHA256:exemplo"

    def _scan(self, ip: str) -> Scene:
        """varredura encontra a porta-isca"""
        for protocol in random.choice((["nenhum"], ["nenhum", "http", "ssh", "tls"])):
            yield 1.5, decoy_event(ip, protocol)

    def _brute_force(self, ip: str) -> Scene:
        """força bruta contra o root"""
        for _ in range(16):
            yield 0.7, f"Failed password for root from {ip} port {self._port()} ssh2"

    def _user_enumeration(self, ip: str) -> Scene:
        """tentativa de adivinhar usuários"""
        for user in ("admin", "test", "oracle", "ubuntu", "ftp", "postgres", "guest", "empresa", "backup2"):
            yield 1, f"Failed password for invalid user {user} from {ip} port {self._port()} ssh2"

    def _breached_account(self, ip: str) -> Scene:
        """senha descoberta depois de muitas tentativas"""
        for _ in range(9):
            yield 0.8, f"Failed password for suporte from {ip} port {self._port()} ssh2"
        yield 0.8, f"Accepted password for suporte from {ip} port {self._port()} ssh2"


Sensor = SSHLogSensor | DecoySensor | DemoSensor


class NetworkMonitor:
    """Monitoramento contínuo: executa cada sensor na própria thread e o reinicia se falhar"""

    RETRY_SECONDS = 10

    def __init__(self, sensors: list[Sensor], logger: SecurityLogger) -> None:
        self.sensors = sensors
        self.logger = logger
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        for sensor in self.sensors:
            thread = threading.Thread(target=self._keep_running, args=(sensor,), name=sensor.name, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=5)

    def _keep_running(self, sensor: Sensor) -> None:
        while not self._stop.is_set():
            try:
                sensor.run(self._stop)
            except Exception as e:  # noqa: BLE001 - um sensor com defeito não pode derrubar os outros
                sensor.status = f"falhou: {e}"
                self.logger.log_activity(
                    f"Sensor {sensor.name} falhou: {e}. Nova tentativa em {self.RETRY_SECONDS}s", "error"
                )
                self._stop.wait(self.RETRY_SECONDS)
