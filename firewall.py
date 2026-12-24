"""Validação de IPs e bloqueio no firewall"""
import ipaddress
import sys
import time
from pathlib import Path

# Faixas reservadas para documentação (RFC 5737). Não pertencem a ninguém, por isso a demo as usa.
DEMO_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
LAN_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10")
]


class FirewallError(RuntimeError):
    """O firewall não confirmou a operação"""


class ProtectedIPError(ValueError):
    """O IP faz parte da própria infraestrutura e não pode ser bloqueado"""


def normalize_ip(text):
    """Valida o texto e devolve o IP em forma canônica. Lança ValueError se não for um IP"""
    address = ipaddress.ip_address(str(text).strip().partition("%")[0])
    return str(getattr(address, "ipv4_mapped", None) or address)


def _in_any(address, networks):
    return any(address in network for network in networks)


def is_local_network(ip):
    """Diz se o IP é da rede local ou da própria máquina, e não da internet"""
    address = ipaddress.ip_address(ip)
    return address.is_loopback or _in_any(address, LAN_NETWORKS)


def _read_lines(path):
    try:
        return Path(path).read_text().splitlines()
    except OSError:
        return []


def local_addresses():
    """Endereços de todas as interfaces desta máquina (Linux)"""
    found = set()
    current = None
    for line in _read_lines("/proc/net/fib_trie"):
        if "|--" in line:
            current = line.split()[-1]
        elif "host LOCAL" in line and current:
            found.add(current)
    for line in _read_lines("/proc/net/if_inet6"):
        found.add(str(ipaddress.IPv6Address(bytes.fromhex(line.split()[0]))))
    return found


def default_gateways():
    """Roteadores por onde esta máquina sai para a rede (Linux)"""
    found = set()
    for line in _read_lines("/proc/net/route")[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000" and fields[2] != "00000000":
            found.add(str(ipaddress.IPv4Address(int(fields[2], 16).to_bytes(4, sys.byteorder))))
    for line in _read_lines("/proc/net/ipv6_route"):
        fields = line.split()
        if len(fields) > 4 and fields[0] == "0" * 32 and fields[1] == "00" and fields[4] != "0" * 32:
            found.add(str(ipaddress.IPv6Address(bytes.fromhex(fields[4]))))
    return found


def dns_servers():
    """Servidores DNS em uso, incluindo os reais por trás do systemd-resolved"""
    found = set()
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        for line in _read_lines(path):
            fields = line.split()
            if len(fields) > 1 and fields[0] == "nameserver":
                try:
                    found.add(normalize_ip(fields[1]))
                except ValueError:
                    continue
    return found


class ProtectedIPs:
    """Endereços que o agente nunca bloqueia, seja qual for a decisão"""

    def __init__(self, extra=(), allow_lan=False, demo=False):
        self._extra = [ipaddress.ip_network(item, strict=False) for item in extra]
        self._allow_lan = allow_lan
        self._demo = demo

    def reason(self, ip):
        """Explica por que o IP é protegido, ou devolve None se ele puder ser bloqueado"""
        address = ipaddress.ip_address(normalize_ip(ip))
        if self._demo and _in_any(address, DEMO_NETWORKS):
            return None
        if _in_any(address, self._extra):
            return "está na sua lista de IPs protegidos"
        # Lidos a cada consulta porque mudam quando a máquina troca de rede
        if str(address) in local_addresses():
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

    def __init__(self, clock=time.time):
        self._clock = clock
        self._expires = {}

    def block(self, ip, seconds):
        self._expires[normalize_ip(ip)] = self._clock() + seconds

    def unblock(self, ip):
        self._expires.pop(normalize_ip(ip), None)

    def is_blocked(self, ip):
        return self._expires.get(normalize_ip(ip), 0) > self._clock()
