"""Validação de IPs e bloqueio no firewall"""

import ipaddress
import math
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

PROGRAM_FOLDERS = "/usr/sbin:/usr/bin:/sbin:/bin"

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Faixas reservadas para testes de rede (RFC 2544) e documentação (RFC 5737). Não pertencem a ninguém, por isso a demo
# as usa
DEMO_NETWORKS = [
    ipaddress.ip_network(n) for n in ("198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
LAN_NETWORKS = [
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10")
]


class FirewallError(RuntimeError):
    """O firewall não confirmou a operação"""


class ProtectedIPError(ValueError):
    """O IP faz parte da própria infraestrutura e não pode ser bloqueado"""


def normalize_ip(text: str) -> str:
    """Valida o texto e devolve o IP em forma canônica. Lança ValueError se não for um IP"""
    address = ipaddress.ip_address(text.strip().partition("%")[0])
    return str(getattr(address, "ipv4_mapped", None) or address)


def _in_any(address: Address, networks: Iterable[Network]) -> bool:
    return any(address in network for network in networks)


def is_local_network(ip: str) -> bool:
    """Diz se o IP é da rede local ou da própria máquina, e não da internet"""
    address = ipaddress.ip_address(ip)
    return address.is_loopback or _in_any(address, LAN_NETWORKS)


def ipv6_block_target(ip: str) -> str:
    """No IPv6 o atacante troca o endereço final à vontade. Bloqueia o /64, salvo se ele inclui esta máquina"""
    address = ipaddress.ip_address(normalize_ip(ip))
    if address.version != 6:
        return str(address)
    prefix = ipaddress.ip_network(f"{address}/64", strict=False)
    for local in local_addresses():
        try:
            if ipaddress.ip_address(local) in prefix:
                return str(address)
        except ValueError:
            continue
    return str(prefix)


def read_lines(path: str) -> list[str]:
    """Linhas de um arquivo do sistema, ou nenhuma se ele não existir nesta máquina"""
    try:
        return Path(path).read_text().splitlines()
    except OSError:
        return []


def system_program(name: str) -> str | None:
    """Caminho de um programa, procurado só nas pastas do sistema"""
    return shutil.which(name, path=PROGRAM_FOLDERS)


def local_addresses() -> set[str]:
    """Endereços de todas as interfaces desta máquina (Linux)"""
    found: set[str] = set()
    current = None
    for line in read_lines("/proc/net/fib_trie"):
        if "|--" in line:
            current = line.split()[-1]
        elif "host LOCAL" in line and current:
            found.add(current)
    for line in read_lines("/proc/net/if_inet6"):
        found.add(str(ipaddress.IPv6Address(bytes.fromhex(line.split()[0]))))
    return found


def default_gateways() -> set[str]:
    """Roteadores por onde esta máquina sai para a rede (Linux)"""
    found: set[str] = set()
    for line in read_lines("/proc/net/route")[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000" and fields[2] != "00000000":
            found.add(str(ipaddress.IPv4Address(int(fields[2], 16).to_bytes(4, sys.byteorder))))
    for line in read_lines("/proc/net/ipv6_route"):
        fields = line.split()
        if len(fields) > 4 and fields[0] == "0" * 32 and fields[1] == "00" and fields[4] != "0" * 32:
            found.add(str(ipaddress.IPv6Address(bytes.fromhex(fields[4]))))
    return found


def dns_servers() -> set[str]:
    """Servidores DNS em uso, incluindo os reais por trás do systemd-resolved"""
    found: set[str] = set()
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        for line in read_lines(path):
            fields = line.split()
            if len(fields) > 1 and fields[0] == "nameserver":
                try:
                    found.add(normalize_ip(fields[1]))
                except ValueError:
                    continue
    return found


class ProtectedIPs:
    """Endereços que o agente nunca bloqueia, seja qual for a decisão"""

    def __init__(self, extra: Iterable[str] = (), allow_lan: bool = False, demo: bool = False) -> None:
        self._extra = [ipaddress.ip_network(item, strict=False) for item in extra]
        self._allow_lan = allow_lan
        self._demo = demo

    def is_listed(self, ip: str) -> bool:
        """Diz se o IP está na lista que a pessoa escreveu"""
        return _in_any(ipaddress.ip_address(normalize_ip(ip)), self._extra)

    def reason(self, ip: str) -> str | None:
        """Explica por que o IP é protegido, ou devolve None se ele puder ser bloqueado"""
        address = ipaddress.ip_address(normalize_ip(ip))
        if self._demo and _in_any(address, DEMO_NETWORKS):
            return None
        if self.is_listed(ip):
            return "está na sua lista de IPs protegidos"
        # Lidos a cada consulta porque mudam quando a máquina troca de rede
        if address.is_loopback or str(address) in local_addresses():
            return "é desta própria máquina"
        if str(address) in default_gateways():
            return "é o roteador da rede"
        if str(address) in dns_servers():
            return "é o servidor DNS em uso"
        if self._allow_lan and _in_any(address, LAN_NETWORKS):
            return None
        if address.is_multicast or not address.is_global:
            return "é da rede local ou de uso reservado"
        return None


class SimulatedFirewall:
    """Guarda os bloqueios na memória e não toca no sistema"""

    name = "simulado"

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._expires: dict[str, float] = {}

    def restore(self, blocks: dict[str, float]) -> None:
        self._expires.clear()
        for ip, seconds in blocks.items():
            self.block(ip, seconds)

    def block(self, ip: str, seconds: float) -> None:
        self._expires[self._key(ip)] = self._clock() + seconds

    def unblock(self, *ips: str) -> None:
        for ip in ips:
            self._expires.pop(self._key(ip), None)

    def is_blocked(self, ip: str) -> bool:
        return self._expires.get(self._key(ip), 0) > self._clock()

    @staticmethod
    def _key(ip: str) -> str:
        address = ipaddress.ip_address(normalize_ip(ip))
        if address.version == 6:
            return str(ipaddress.ip_network(f"{address}/64", strict=False))
        return str(address)


class NftFirewall:
    """Bloqueia de verdade, com o nftables do Linux.

    Usa uma tabela só do agente, sem mexer nas regras do firewalld ou do ufw. O prazo de cada bloqueio
    fica no kernel, que libera o IP mesmo que o agente pare.
    """

    name = "nftables"
    TABLE = "inet agente_seguranca"
    # Recria a tabela se outro programa a tiver apagado e não muda nada se ela existir
    STRUCTURE = f"""
add table {TABLE}
add set {TABLE} bloqueados4 {{ type ipv4_addr; flags timeout; size 65535; }}
add set {TABLE} bloqueados6 {{ type ipv6_addr; flags timeout, interval; size 65535; }}
add chain {TABLE} entrada {{ type filter hook prerouting priority raw; policy accept; }}
flush chain {TABLE} entrada
add rule {TABLE} entrada ip saddr @bloqueados4 drop
add rule {TABLE} entrada ip6 saddr @bloqueados6 drop
"""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def restore(self, blocks: dict[str, float]) -> None:
        """Deixa exatamente estes bloqueios: IP → segundos que faltam"""
        targets: dict[str, float] = {}
        for ip, seconds in blocks.items():
            target = self._target(ip)
            targets[target] = max(targets.get(target, 0), seconds)
        self._run(
            self.STRUCTURE,
            f"flush set {self.TABLE} bloqueados4",
            f"flush set {self.TABLE} bloqueados6",
            *(self._element("add", target, seconds) for target, seconds in targets.items()),
        )

    def block(self, ip: str, seconds: float) -> None:
        target = self._target(ip)
        try:
            # Sozinha, esta operação é cinco vezes mais rápida, o que faz diferença num ataque de centenas de IPs
            self._run(self._element("create", target, seconds))
        except FirewallError:
            # A tabela sumiu ou o IP já estava nela. Em kernels antigos, adicionar de novo não renova o prazo, e
            # remover antes funciona em todos
            self._run(self.STRUCTURE, *self._removal(ip), self._element("add", target, seconds))
        self._drop_connections(ip)

    def unblock(self, *ips: str) -> None:
        self._run(self.STRUCTURE, *(command for ip in ips for command in self._removal(ip)))

    def is_blocked(self, ip: str) -> bool:
        try:
            self._run(self._element("get", self._target(ip)))
        except FirewallError:
            return False
        return True

    def clear(self) -> None:
        """Apaga a tabela do agente e, com ela, todos os bloqueios"""
        self._run(f"add table {self.TABLE}", f"delete table {self.TABLE}")

    def _drop_connections(self, ip: str) -> None:
        """Encerra as conexões que o IP já tinha.

        O bloqueio só impede novos pacotes: sem isto, as conexões de uma enxurrada continuariam ocupando
        as vagas do serviço por minutos, e ele seguiria fora do ar.
        """
        program = system_program("ss")
        address = ipaddress.ip_address(normalize_ip(ip))
        target = f"[{address}]" if address.version == 6 else str(address)
        if program:
            try:
                subprocess.run(
                    [program, "--tcp", "--numeric", "--kill", "dst", target],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass  # o bloqueio já vale; as conexões antigas acabam sozinhas

    def _removal(self, ip: str) -> tuple[str, str]:
        # Remover quem não está na lista é um erro, por isso o IP é adicionado antes
        target = self._target(ip)
        return self._element("add", target, 1), self._element("delete", target)

    def _target(self, ip: str) -> str:
        address = ipaddress.ip_address(normalize_ip(ip))
        return ipv6_block_target(ip) if address.version == 6 else str(address)

    def _element(self, verb: str, target: str, seconds: float | None = None) -> str:
        network = ipaddress.ip_network(target, strict=False)
        timeout = "" if seconds is None else f" timeout {max(1, math.ceil(seconds))}s"
        shown = str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)
        return f"{verb} element {self.TABLE} bloqueados{network.version} {{ {shown}{timeout} }}"

    def _run(self, *commands: str) -> None:
        """Executa tudo em uma única transação: ou vale inteira, ou nada muda"""
        program = system_program("nft")
        if not program:
            raise FirewallError("o programa nft não está instalado")
        try:
            with self._lock:
                result = subprocess.run(
                    [program, "-f", "-"],
                    input="\n".join(commands),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,  # a recusa é tratada logo abaixo, com o motivo
                )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise FirewallError(f"o nft não respondeu ({type(e).__name__})") from e
        if "Operation not permitted" in result.stderr:
            raise FirewallError("falta a permissão de rede (CAP_NET_ADMIN)")
        if result.returncode != 0:
            raise FirewallError(result.stderr.strip().partition("\n")[0] or "o nft recusou a operação")


Firewall = SimulatedFirewall | NftFirewall
