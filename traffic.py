"""Leitura do tráfego: percebe enxurradas (DoS e DDoS) e injeção de SQL"""

import ipaddress
import re
import subprocess
import sys
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, NamedTuple
from urllib.parse import unquote_plus

from config import DISTRIBUTED_POINTS, IDLE_CONNECTION_POINTS, OPEN_CONNECTION_POINTS, REQUEST_POINTS
from firewall import normalize_ip, read_lines, system_program
from risk import points_for

REPORT_INTERVAL = 60  # uma enxurrada que continua é relatada de novo a cada minuto
REQUEST_WINDOW = 10  # o ritmo de requisições é a média destes segundos, para não punir uma página pesada

CROWDED_QUEUE = 20  # com tantas conexões à espera, de atendimento ou do resto de um pedido, o serviço está lotado
SILENCE = 1  # segundos. Quem visita um site faz o pedido assim que se conecta
DRIP = 2  # segundos. Um pedido que ainda chega em pedaços depois disto não é de um navegador
LONGEST_REQUEST = 8192  # bytes. Quem mandou mais do que isto está enviando um arquivo, o que demora mesmo
MEMORY = 3  # minutos durante os quais se lembra de quem pediu algo
CALM_LIMIT = 2000  # conexões. Examinar mais do que isto custa caro, e só vale a pena com o serviço lotado
SYN_FLOOD = 100  # por segundo. Os pedidos de conexão que chegam com a fila dos incompletos já cheia
SYN_REPORT_INTERVAL = 10  # segundos entre um relato e outro, enquanto um SYN flood continua
UDP_FLOOD = 500  # datagramas por segundo. Abaixo disso o movimento normal da máquina não dispara o aviso
UDP_REPORT_INTERVAL = 10
ICMP_FLOOD = 500  # mensagens por segundo. Ping isolado não chega perto disso
ICMP_REPORT_INTERVAL = 10
PROXY_CONNECTIONS = 40  # abaixo disso, um IP sozinho ainda pode ser um visitante pesado
PROXY_SHARE = 0.85  # fração das conexões nas mãos de poucos IPs
PROXY_HOLD = 15  # segundos em que essa concentração precisa durar, para não confundir com um pico
PROXY_MAX_IPS = 5
# Nestes serviços é o servidor que fala primeiro (FTP, SSH, e-mail e MySQL): esperar calado é o normal
GREETING_PORTS = {21, 22, 25, 110, 143, 587, 3306}

# Estados de uma conexão, como o kernel os numera
LISTENING = "0A"
OPEN = ("01", "08")  # estabelecida, ou só o visitante desligou: as duas ocupam uma vaga do serviço

IPFilter = Callable[[str], bool]

_COMMAND = (
    r"(?:drop|alter|create|truncate)\s+(?:table|database|user)|insert\s+into|delete\s+from"
    r"|update\s+\w{1,64}\s+set|declare\s+@|exec(?:ute)?[\s(]"
)
# O que procurar em cada linha, já decodificada e em minúsculas. Cada padrão exige a forma de um comando,
# porque palavras soltas aparecem em buscas legítimas, como "union select committee".
# As repetições têm limite para que uma linha feita de propósito não consiga travar a leitura
_SQL_INJECTION = [
    (technique, re.compile(pattern))
    for technique, pattern in (
        (
            "união de consultas",
            r"\bunion\b[\s(]+(?:(?:all|distinct)\b[\s(]+)?select\b[\s(]*(?:null\b|[\d'\"@*]|\w{1,64}\s?(?:[,(]|from\b))",
        ),
        ("consulta embutida", r"\(\s{0,9}select\b(?:\s{0,9}\(|.{1,200}?\bfrom\b)"),
        # Os comentários completos já saíram do texto: este é o fim de um que começa em outro campo
        ("consulta dividida por comentário", r"\*/\s{0,9}(?:union|select)\b"),
        (
            "condição sempre verdadeira",
            r"(?:\b(?:or|and)\b|\|\|)[\s(]{0,9}(['\"]?)(\w{1,64})\1\s{0,9}=\s{0,9}(['\"]?)\2\b",
        ),
        ("fim da consulta cortado", r"'[\s)]{0,9}--|\border\s+by\s+\d{1,4}\s?(?:--|#)"),
        ("comando encadeado", rf";\s{{0,9}}(?:{_COMMAND})"),
        ("atraso proposital", r"\b(?:sleep|pg_sleep|benchmark)\s?\(\s?\d|\bwaitfor\s+delay\b"),
        (
            "leitura da estrutura do banco",
            r"\bfrom\s+(?:information_schema|sqlite_master|pg_catalog|pg_tables|sysobjects|all_tables)\b",
        ),
        ("erro provocado", r"\b(?:extractvalue|updatexml)\s?\("),
        ("ferramenta sqlmap", r"\bsqlmap/\d"),
    )
]
# Como o nginx e o Apache anotam que desistiram de esperar pelo resto de um pedido. Sem o começo do pedido, é só uma
# conexão que o navegador deixou de reserva
_GAVE_UP = re.compile(r' HTTP/[\d.]{1,3}" 408 ')
# Cada linha do ss traz os dois endereços e, depois, os contadores do kernel
_SS_CONNECTION = re.compile(r"\S+:(?P<port>\d+)\s+(?P<ip>\S+):(?P<origin>\d+)\s")
_SS_COUNTER = re.compile(r"\b(bytes_received|bytes_acked|lastrcv):(\d+)")
_NO_BRACKETS = str.maketrans("", "", "[]")
# Comentários servem de disfarce no lugar dos espaços. O MySQL ainda executa o que vem dentro de /*! */
_SQL_COMMENT = re.compile(r"/\*(?:!\d{0,6}(.{0,64}?)|.{0,64}?)\*/")


def sql_injection_techniques(text: str) -> list[str]:
    """Aponta as técnicas de injeção de SQL presentes em uma linha do log, só pelo nome dado aqui"""
    # Codificar duas vezes também é um disfarce comum
    text = _SQL_COMMENT.sub(r" \1 ", unquote_plus(unquote_plus(text)).lower())
    return [technique for technique, pattern in _SQL_INJECTION if pattern.search(text)]


def _from_kernel(address: str) -> str:
    """Traduz um IP de /proc/net/tcp, escrito em blocos de 32 bits na ordem de bytes da máquina"""
    blocks = [int(address[i : i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(address), 8)]
    return normalize_ip(str(ipaddress.ip_address(b"".join(blocks))))


@dataclass
class Service:
    """Um serviço desta máquina, visto pelas conexões que recebe"""

    waiting: int = 0  # conexões na fila, à espera de atendimento
    visitors: Counter[str] = field(default_factory=Counter)  # IP → conexões abertas

    @property
    def crowded(self) -> bool:
        return self.waiting >= CROWDED_QUEUE


def read_services() -> dict[int, Service]:
    """O que acontece em cada porta atendida por esta máquina (Linux).

    Só contam as conexões que se completaram. Antes disso a origem pode ser falsa, e a defesa puniria inocentes:
    de uma enxurrada de pedidos incompletos (SYN flood) cuida o próprio kernel, com SYN cookies.
    """
    services: dict[str, Service] = {}
    visits: Counter[tuple[str, str]] = Counter()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in read_lines(path)[1:]:
            _, local, remote, state, queues = line.split(maxsplit=5)[:5]
            local_ip, _, port = local.partition(":")
            if state == LISTENING:
                services.setdefault(port, Service()).waiting += int(queues.partition(":")[2], 16)
            elif state in OPEN:
                remote_ip = remote.partition(":")[0]
                if remote_ip != local_ip:  # a máquina conversando com ela mesma não é um visitante
                    visits[port, remote_ip] += 1
    for (port, remote_ip), total in visits.items():
        if port in services:  # as demais foram abertas por esta máquina
            services[port].visitors[_from_kernel(remote_ip)] += total
    return {int(port, 16): service for port, service in services.items()}


class Connection(NamedTuple):
    """Uma conexão aberta com um serviço desta máquina, como o kernel a descreve"""

    port: int
    ip: str
    origin: str  # porta de origem: com o IP, identifica a conexão
    received: int  # bytes que o visitante mandou
    quiet: float  # segundos desde que ele mandou algo ou, se nunca mandou, desde que se conectou
    answered: bool  # se ele já recebeu alguma resposta


def _inspect(ports: Iterable[int]) -> Iterator[Connection]:
    """Examina as conexões abertas com estas portas"""
    program = system_program("ss")
    if not program:
        return
    command = [program, "--no-header", "--numeric", "--tcp", "--info", "--oneline"]
    states = ["state", "established", "state", "close-wait"]
    wanted = " or ".join(f"sport = :{port}" for port in ports)
    try:
        result = subprocess.run([*command, *states, wanted], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return
    for line in result.stdout.splitlines():
        if match := _SS_CONNECTION.search(line):
            # O kernel omite os contadores que estão em zero
            counters = {name: int(value) for name, value in _SS_COUNTER.findall(line)}
            yield Connection(
                port=int(match["port"]),
                ip=normalize_ip(match["ip"].translate(_NO_BRACKETS)),
                origin=match["origin"],
                received=counters.get("bytes_received", 0),
                quiet=counters.get("lastrcv", 0) / 1000,
                answered="bytes_acked" in counters,
            )


class IdleMeter:
    """Acha quem lota um serviço sem completar um pedido, o que separa um ataque de um pico de visitas.

    Nos dois a fila enche, mas no pico todos pedem algo. Só que o navegador encerra a conexão em que pediu a página e
    pode deixar aberta outra, de reserva. Por isso é preciso acompanhar as conexões desde antes e lembrar quem já pediu.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._measured = self._turned = clock()
        self._started: dict[tuple[str, str], float] = {}  # (IP, porta de origem) → quando começou um pedido
        self._asking: set[tuple[str, str]] = set()  # conexões abertas que fizeram um pedido
        self._asked: deque[Counter[str]] = deque([Counter()], maxlen=MEMORY)  # as que se encerraram, minuto a minuto

    def update(self, services: Mapping[int, Service]) -> Counter[str]:
        """Deve ser chamado o tempo todo, e não só no ataque. Devolve IP → conexões inúteis, se elas lotam um serviço"""
        now = self._clock()
        watched = {
            port: service
            for port, service in services.items()
            if port not in GREETING_PORTS and (service.crowded or 0 < service.visitors.total() <= CALM_LIMIT)
        }
        if now - self._measured < 1 and not any(service.crowded for service in watched.values()):
            return Counter()
        self._measured = now
        if now - self._turned >= 60:
            self._turned = now
            self._asked.append(Counter())

        idle = self._find_idle(watched, now)
        requests = sum(self._asked, Counter(ip for ip, _ in self._asking))
        found: Counter[str] = Counter()
        for port, service in watched.items():
            # Para cada conexão em que pediu algo, um navegador pode ter deixado uma ou duas de reserva
            accused = Counter({ip: total for ip, total in idle[port].items() if total > 2 * requests[ip]})
            # Uma rede ruim também atrasa um pedido. Só é ataque se quem nada completa ocupa metade das conexões
            if service.crowded and accused.total() >= service.visitors.total() / 2:
                found += accused
        return found

    def _find_idle(self, watched: Mapping[int, Service], now: float) -> dict[int, Counter[str]]:
        """Separa as conexões que só ocupam lugar, por porta e IP, e atualiza a memória de quem pediu algo"""
        idle: dict[int, Counter[str]] = {port: Counter() for port in watched}
        started: dict[tuple[str, str], float] = {}
        asking: set[tuple[str, str]] = set()
        for connection in _inspect(watched) if watched else ():
            key = connection.ip, connection.origin
            if connection.received > 1:  # o kernel conta o aviso de que o visitante desligou como um byte
                started[key] = self._started.get(key, now)
                # O pedido chega inteiro de uma vez. Quem segue mandando pedaços dele não quer terminar (Slowloris)
                last_piece = now - connection.quiet
                useless = (
                    not connection.answered
                    and connection.received < LONGEST_REQUEST
                    and last_piece - started[key] >= DRIP
                )
                if not useless:
                    asking.add(key)
            else:
                useless = connection.quiet >= SILENCE
            if useless and connection.ip in watched[connection.port].visitors:
                idle[connection.port][connection.ip] += 1
        self._asked[-1].update(ip for ip, _ in self._asking - started.keys())
        self._started, self._asking = started, asking
        return idle


def read_syn_overflow() -> tuple[int, int]:
    """Pedidos de conexão que chegaram com a fila dos incompletos cheia, desde que a máquina foi ligada (Linux).

    Devolve quantos o kernel conteve, com SYN cookies, e quantos perdeu, por estar com essa proteção desligada.
    """
    rows = [line.split() for line in read_lines("/proc/net/netstat") if line.startswith("TcpExt:")]
    counters = dict(zip(*rows, strict=False)) if len(rows) == 2 else {}
    return int(counters.get("TCPReqQFullDoCookies", 0)), int(counters.get("TCPReqQFullDrop", 0))


class SynFloodMeter:
    """Percebe um SYN flood: pedidos de conexão que nunca se completam, só para encher a fila de espera do kernel.

    A origem deles pode ser falsa. Por isso não há quem bloquear, só o que avisar.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._measured: tuple[float, int, int] | None = None  # (quando, contidos, perdidos)
        self._reported = float("-inf"), True  # último relato: (quando, se o ataque estava contido)

    def update(self, contained: int, lost: int) -> list[dict[str, Any]]:
        """Recebe os contadores do kernel, que só crescem. Relata o ataque ao começar, ao mudar e enquanto continua"""
        now = self._clock()
        if self._measured and now - self._measured[0] < 1:
            return []
        when, last_contained, last_lost = self._measured or (now - 1, contained, lost)
        self._measured = now, contained, lost
        rate = (contained - last_contained + lost - last_lost) / (now - when)
        holding = lost == last_lost
        reported, was_holding = self._reported
        if rate < SYN_FLOOD or (holding == was_holding and now - reported < SYN_REPORT_INTERVAL):
            return []
        self._reported = now, holding
        details = {"rate": round(rate), "contained": holding}
        return [{"source": "trafego", "ip": "", "kind": "syn_flood", "details": details}]


def read_udp_datagrams() -> int:
    """Datagramas UDP recebidos desde que a máquina ligou, IPv4 e IPv6"""
    total = 0
    rows = [line.split() for line in read_lines("/proc/net/snmp") if line.startswith("Udp:")]
    if len(rows) == 2:
        counters = dict(zip(*rows, strict=False))
        total += int(counters.get("InDatagrams", 0))
    for line in read_lines("/proc/net/snmp6"):
        fields = line.split()
        if len(fields) == 2 and fields[0] == "Udp6InDatagrams":
            total += int(fields[1])
    return total


class UdpFloodMeter:
    """Percebe uma enxurrada UDP. A origem pode ser falsa, então só avisa, sem bloquear ninguém"""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._measured: tuple[float, int] | None = None
        self._reported = float("-inf")

    def update(self, datagrams: int) -> list[dict[str, Any]]:
        now = self._clock()
        if self._measured and now - self._measured[0] < 1:
            return []
        when, last = self._measured or (now - 1, datagrams)
        self._measured = now, datagrams
        rate = (datagrams - last) / (now - when)
        if rate < UDP_FLOOD or now - self._reported < UDP_REPORT_INTERVAL:
            return []
        self._reported = now
        return [{"source": "trafego", "ip": "", "kind": "udp_flood", "details": {"rate": round(rate)}}]


def describe_udp_flood(rate: int) -> str:
    amount = f"{rate:,} datagramas UDP por segundo.".replace(",", ".")
    return (
        f"{amount} A origem pode ser falsa, então ninguém é bloqueado. "
        "Um ataque desses se contém antes do servidor, no provedor ou em uma CDN."
    )


def read_icmp_messages() -> int:
    """Mensagens ICMP recebidas desde que a máquina ligou, IPv4 e IPv6"""
    total = 0
    rows = [line.split() for line in read_lines("/proc/net/snmp") if line.startswith("Icmp:")]
    if len(rows) == 2:
        counters = dict(zip(*rows, strict=False))
        total += int(counters.get("InMsgs", 0))
    for line in read_lines("/proc/net/snmp6"):
        fields = line.split()
        if len(fields) == 2 and fields[0] == "Icmp6InMsgs":
            total += int(fields[1])
    return total


class IcmpFloodMeter:
    """Percebe uma enxurrada ICMP. A origem pode ser falsa, então só avisa, sem bloquear ninguém"""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._measured: tuple[float, int] | None = None
        self._reported = float("-inf")

    def update(self, messages: int) -> list[dict[str, Any]]:
        now = self._clock()
        if self._measured and now - self._measured[0] < 1:
            return []
        when, last = self._measured or (now - 1, messages)
        self._measured = now, messages
        rate = (messages - last) / (now - when)
        if rate < ICMP_FLOOD or now - self._reported < ICMP_REPORT_INTERVAL:
            return []
        self._reported = now
        return [{"source": "trafego", "ip": "", "kind": "icmp_flood", "details": {"rate": round(rate)}}]


def describe_icmp_flood(rate: int) -> str:
    amount = f"{rate:,} mensagens ICMP por segundo.".replace(",", ".")
    return (
        f"{amount} A origem pode ser falsa, então ninguém é bloqueado. "
        "Um ataque desses se contém antes do servidor, no provedor ou em uma CDN."
    )


class ProxyFrontMeter:
    """Percebe quando poucos IPs concentram as conexões: o site pode estar atrás de uma CDN ou de um proxy.

    Não bloqueia e não protege esses IPs sozinho: um único atacante também pode concentrar o movimento.
    O aviso pede para colocá-los em IPS_PROTEGIDOS se forem mesmo a frente do site.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic, expected: IPFilter = lambda ip: False) -> None:
        self._clock = clock
        self._expected = expected
        self._seen: tuple[tuple[str, ...], float] | None = None
        self._reported = float("-inf")

    def update(self, visitors: Mapping[str, int]) -> list[dict[str, Any]]:
        now = self._clock()
        visible = {ip: amount for ip, amount in visitors.items() if not self._expected(ip)}
        front = _front_ips(visible)
        if not front:
            self._seen = None
            return []
        if self._seen is None or self._seen[0] != front:
            self._seen = front, now
            return []
        if now - self._seen[1] < PROXY_HOLD or now - self._reported < REPORT_INTERVAL:
            return []
        self._reported = now
        return [
            {
                "source": "trafego",
                "ip": "",
                "kind": "proxy_na_frente",
                "details": {"ips": list(front), "conexoes": sum(visible.values())},
            }
        ]


def _front_ips(visitors: Mapping[str, int]) -> tuple[str, ...]:
    total = sum(visitors.values())
    if total < PROXY_CONNECTIONS:
        return ()
    ranked = sorted(visitors, key=lambda ip: visitors[ip], reverse=True)
    held: list[str] = []
    taken = 0
    for ip in ranked:
        held.append(ip)
        taken += visitors[ip]
        if taken / total >= PROXY_SHARE:
            break
    if not held or len(held) > PROXY_MAX_IPS:
        return ()
    return tuple(sorted(held))


def describe_proxy_front(ips: list[str], conexoes: int) -> str:
    listed = ", ".join(ips)
    amount = _count_connections(conexoes)
    return (
        f"{amount} chegam por {listed}. Se o site está atrás de uma CDN ou de um proxy, "
        "coloque esses IPs em IPS_PROTEGIDOS: bloqueá-los tiraria os visitantes do ar. "
        "Se forem o próprio ataque, não os proteja."
    )


def _count_connections(conexoes: int) -> str:
    return f"{conexoes} conexões" if conexoes != 1 else "1 conexão"


def describe_syn_flood(rate: int, contained: bool) -> str:
    """Explica o ataque e, se o Linux não o estiver contendo, o que fazer"""
    attack = f"{rate:,} pedidos de conexão incompletos por segundo.".replace(",", ".")
    if contained:
        return f"{attack} O Linux está contendo, com SYN cookies. Ninguém é bloqueado, porque a origem pode ser falsa."
    return (
        f"{attack} A proteção do Linux está desligada, e quem chega não consegue se conectar. "
        "Para ligar: sudo sysctl -w net.ipv4.tcp_syncookies=1"
    )


class FloodMeter:
    """Transforma medições periódicas em eventos, só quando um IP passa do comum.

    `expected` aponta de quem se espera muito volume, como uma CDN, que junta os acessos de muita gente.
    """

    def __init__(
        self,
        measure: Literal["conexoes", "sem_pedido", "requisicoes"],
        clock: Callable[[], float] = time.monotonic,
        expected: IPFilter = lambda ip: False,
    ) -> None:
        self._clock = clock
        self._expected = expected
        self._measure = measure
        self._table = {
            "conexoes": OPEN_CONNECTION_POINTS,
            "sem_pedido": IDLE_CONNECTION_POINTS,
            "requisicoes": REQUEST_POINTS,
        }[measure]
        self._reported: dict[str, tuple[int, float]] = {}  # ip → (nível já relatado, quando)

    def update(self, amounts: Mapping[str, int]) -> list[dict[str, Any]]:
        """Recebe quanto cada IP ocupa agora. Relata os que subiram de nível e, a cada minuto, os que continuam"""
        now = self._clock()
        self._reported = {ip: last for ip, last in self._reported.items() if now - last[1] < REPORT_INTERVAL}
        flooding = {
            ip: amount for ip, amount in amounts.items() if points_for(self._table, amount) and not self._expected(ip)
        }
        # Um ataque vem em ondas: quando uns são barrados, outros ocupam o lugar. Os do último minuto contam juntos
        attackers = len(flooding.keys() | self._reported.keys())
        shared = points_for(DISTRIBUTED_POINTS, attackers)
        events: list[dict[str, Any]] = []
        for ip, amount in flooding.items():
            level = points_for(self._table, amount) + shared
            if level > self._reported.get(ip, (0, 0))[0]:
                self._reported[ip] = (level, now)
                details = {"measure": self._measure, "amount": amount, "ips": attackers}
                events.append({"source": "trafego", "ip": ip, "kind": "enxurrada", "details": details})
        return events


class SiteLog:
    """Lê o log de acesso de um site, no formato padrão do nginx e do Apache, que começa pelo IP do visitante"""

    def __init__(self, clock: Callable[[], float] = time.monotonic, expected: IPFilter = lambda ip: False) -> None:
        self._clock = clock
        self._requests = FloodMeter("requisicoes", clock, expected)
        self._unfinished = FloodMeter("sem_pedido", clock, expected)
        # Pedidos de cada IP, segundo a segundo: todos, e os que o servidor desistiu de esperar
        self._seconds: deque[Counter[str]] = deque([Counter()], maxlen=REQUEST_WINDOW)
        self._given_up: deque[Counter[str]] = deque([Counter()], maxlen=REQUEST_WINDOW)
        self._measured = clock()

    def read(self, lines: Iterable[str]) -> list[dict[str, Any]]:
        """Devolve o que as linhas novas revelam. Deve ser chamado a cada segundo, mesmo sem nenhuma"""
        events: list[dict[str, Any]] = []
        for line in lines:
            address, _, visit = line.partition(" ")
            try:
                ip = normalize_ip(address)
            except ValueError:
                continue
            self._seconds[-1][ip] += 1
            if _GAVE_UP.search(visit):
                self._given_up[-1][ip] += 1
            if techniques := sql_injection_techniques(visit):
                events.append(
                    {"source": "site", "ip": ip, "kind": "injecao_sql", "details": {"techniques": techniques}}
                )
        if self._clock() - self._measured >= 1:
            self._measured = self._clock()
            totals: Counter[str] = sum(self._seconds, Counter())
            events += self._requests.update({ip: total // REQUEST_WINDOW for ip, total in totals.items()})
            events += self._unfinished.update(self._never_finish(totals))
            self._seconds.append(Counter())
            self._given_up.append(Counter())
        return events

    def _never_finish(self, totals: Counter[str]) -> Counter[str]:
        """Quem ocupa o site com pedidos que nunca terminam, como faz o Slowloris: IP → quantos.

        Eles são raros no dia a dia. Só são um ataque se forem muitos e a metade de todo o movimento.
        """
        given_up: Counter[str] = sum(self._given_up, Counter())
        if given_up.total() < CROWDED_QUEUE or given_up.total() < totals.total() / 2:
            return Counter()
        return Counter({ip: total for ip, total in given_up.items() if total > totals[ip] / 2})
