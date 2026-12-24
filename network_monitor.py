"""Sensores: transformam o que acontece na máquina em eventos para o agente"""
import hashlib
import random
import re
import threading
import time

from firewall import DEMO_NETWORKS, normalize_ip
from risk import COMMON_TARGETS

_ADDRESS = r"(?P<ip>\S+) port (?P<port>\d+)"
_CLOSED = r"(?:Connection closed by|Connection reset by|Disconnected from|Disconnecting)"

# O nome de usuário é escolhido pelo atacante e pode imitar o resto da linha, como em
# "x from 8.8.8.8 port 1". Por isso a linha inteira precisa casar e, quando a conta não existe,
# ".*" avança até o último endereço, que é o verdadeiro.
_SSHD_PATTERNS = [
    # (evento, a conta existe na máquina?, formato)
    ("login_falhou", False,
     rf"Failed (?:password|keyboard-interactive/pam) for invalid user (?P<user>.*) from {_ADDRESS} ssh2"),
    ("login_falhou", True,
     rf"Failed (?:password|keyboard-interactive/pam) for (?P<user>\S+) from {_ADDRESS} ssh2"),
    ("conexao_recusada", False, rf"Invalid user (?P<user>.*) from {_ADDRESS}"),
    ("conexao_recusada", False, rf"{_CLOSED} invalid user (?P<user>.*) {_ADDRESS}(?:: [^:]*)? \[preauth\]"),
    ("conexao_recusada", True, rf"{_CLOSED} authenticating user (?P<user>\S+) {_ADDRESS}(?:: [^:]*)? \[preauth\]"),
    ("login_aceito", True, rf"Accepted \S+ for (?P<user>\S+) from {_ADDRESS} ssh2(?:: .*)?"),
]
_SSHD_PATTERNS = [(kind, known, re.compile(pattern)) for kind, known, pattern in _SSHD_PATTERNS]


def _label_user(user, known):
    """Contas reais e alvos comuns aparecem pelo nome. O resto é texto livre do atacante e vira um código"""
    if known:
        return user[:32]
    if user.lower() in COMMON_TARGETS:
        return user.lower()
    return "desconhecido-" + hashlib.sha256(user.encode()).hexdigest()[:6]


def parse_sshd_message(message):
    """Converte uma linha de log do sshd em evento, ou devolve None se ela não interessa"""
    for kind, known, pattern in _SSHD_PATTERNS:
        match = pattern.fullmatch(message)
        if not match:
            continue
        try:
            ip = normalize_ip(match["ip"])
        except ValueError:
            return None
        return {"source": "ssh", "ip": ip, "kind": kind,
                "details": {"user": _label_user(match["user"], known), "known": known, "port": int(match["port"])}}
    return None


def decoy_event(ip, protocol):
    return {"source": "porta-isca", "ip": normalize_ip(ip), "kind": "porta_isca", "details": {"protocol": protocol}}


class DemoSensor:
    """Encena ataques. Só a entrada é falsa: as linhas passam pela mesma leitura e decisão do modo real"""

    name = "encenação"
    PAUSE = 8

    def __init__(self, emit, is_blocked, logger):
        self.status = "iniciando"
        self._emit = emit
        self._is_blocked = is_blocked
        self._logger = logger

    def run(self, stop):
        self.status = "ativo"
        scenes = [self._typing_mistake, self._scan, self._brute_force, self._normal_login, self._user_enumeration,
                  self._breached_account]
        while not stop.is_set():
            for scene in scenes:
                self._play(scene, stop)
                if stop.wait(self.PAUSE):
                    return
            random.shuffle(scenes)

    def _play(self, scene, stop):
        ip = str(random.choice(DEMO_NETWORKS)[random.randint(1, 254)])
        self._logger.log_activity(f"🎬 Encenação: {scene.__doc__} ({ip})")
        for delay, content in scene(ip):
            if stop.wait(delay):
                return
            if self._is_blocked(ip):
                self._logger.log_activity(f"🎬 {ip} foi barrado no meio da encenação", "success")
                return
            event = parse_sshd_message(content) if isinstance(content, str) else content
            self._emit({**event, "time": time.time()})

    @staticmethod
    def _port():
        return random.randint(32768, 60999)

    def _typing_mistake(self, ip):
        """alguém erra a própria senha e depois acerta"""
        port = self._port()
        for _ in range(3):
            yield random.uniform(4, 7), f"Failed password for maria from {ip} port {port} ssh2"
        yield 6, f"Accepted password for maria from {ip} port {port} ssh2"

    def _normal_login(self, ip):
        """login normal com chave"""
        yield 1, f"Accepted publickey for joao from {ip} port {self._port()} ssh2: ED25519 SHA256:exemplo"

    def _scan(self, ip):
        """varredura encontra a porta-isca"""
        for protocol in random.choice((["nenhum"], ["nenhum", "http", "ssh", "tls"])):
            yield 1.5, decoy_event(ip, protocol)

    def _brute_force(self, ip):
        """força bruta contra o root"""
        for _ in range(16):
            yield 0.7, f"Failed password for root from {ip} port {self._port()} ssh2"

    def _user_enumeration(self, ip):
        """tentativa de adivinhar usuários"""
        for user in ("admin", "test", "oracle", "ubuntu", "ftp", "postgres", "guest", "empresa", "backup2"):
            yield 1, f"Failed password for invalid user {user} from {ip} port {self._port()} ssh2"

    def _breached_account(self, ip):
        """senha descoberta depois de muitas tentativas"""
        for _ in range(9):
            yield 0.8, f"Failed password for suporte from {ip} port {self._port()} ssh2"
        yield 0.8, f"Accepted password for suporte from {ip} port {self._port()} ssh2"


class NetworkMonitor:
    """Monitoramento contínuo: executa cada sensor na própria thread e o reinicia se falhar"""

    RETRY_SECONDS = 10

    def __init__(self, sensors, logger):
        self.sensors = sensors
        self.logger = logger
        self._stop = threading.Event()
        self._threads = []

    def start(self):
        for sensor in self.sensors:
            thread = threading.Thread(target=self._keep_running, args=(sensor,), name=sensor.name, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=5)

    def _keep_running(self, sensor):
        while not self._stop.is_set():
            try:
                sensor.run(self._stop)
            except Exception as e:  # um sensor com defeito não pode derrubar os outros
                sensor.status = f"falhou: {e}"
                self.logger.log_activity(f"Sensor {sensor.name} falhou: {e}. Nova tentativa em {self.RETRY_SECONDS}s",
                                         "error")
                self._stop.wait(self.RETRY_SECONDS)
