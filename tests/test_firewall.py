import pytest

import firewall
from firewall import ProtectedIPs, SimulatedFirewall, normalize_ip


@pytest.mark.parametrize(
    "text",
    [
        "1.2.3.4; rm -rf /",
        "$(reboot)",
        "1.2.3.4 -j ACCEPT",
        "13.32.24",
        "999.1.1.1",
        "",
        "exemplo.com",
        "1.2.3.4/0",
    ],
)
def test_recusa_o_que_nao_e_ip(text):
    with pytest.raises(ValueError):
        normalize_ip(text)


@pytest.mark.parametrize(
    "text, expected",
    [
        (" 45.33.32.156 ", "45.33.32.156"),
        ("::ffff:45.33.32.156", "45.33.32.156"),  # como um IPv4 chega em um socket IPv6
        ("fe80::1%eth0", "fe80::1"),
        ("2001:DB8:0::1", "2001:db8::1"),
    ],
)
def test_normaliza_formas_equivalentes(text, expected):
    assert normalize_ip(text) == expected


@pytest.fixture
def infrastructure(monkeypatch):
    monkeypatch.setattr(firewall, "local_addresses", lambda: {"45.33.32.1"})
    monkeypatch.setattr(firewall, "default_gateways", lambda: {"192.168.0.1", "45.33.32.254"})
    monkeypatch.setattr(firewall, "dns_servers", lambda: {"9.9.9.9"})


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "::1",
        "192.168.0.77",
        "10.0.0.5",
        "169.254.1.1",
        "224.0.0.1",
        "0.0.0.0",
        "fe80::1",
        "203.0.113.7",
        "45.33.32.1",
        "45.33.32.254",
        "9.9.9.9",
    ],
)
def test_protege_a_propria_infraestrutura(infrastructure, ip):
    assert ProtectedIPs().reason(ip)


def test_ip_publico_comum_pode_ser_bloqueado(infrastructure):
    assert ProtectedIPs().reason("45.33.32.156") is None


def test_lista_do_usuario_aceita_ip_e_faixa(infrastructure):
    protected = ProtectedIPs(extra=["45.33.32.156", "104.16.0.0/16"])
    assert protected.reason("45.33.32.156") and protected.reason("104.16.9.9")
    assert protected.reason("104.17.0.1") is None
    assert protected.is_listed("104.16.9.9") and not protected.is_listed("192.168.0.77")


def test_liberar_a_rede_local_ainda_protege_o_roteador(infrastructure):
    protected = ProtectedIPs(allow_lan=True)
    assert protected.reason("192.168.0.77") is None
    assert protected.reason("192.168.0.1") == "é o roteador da rede"
    assert protected.reason("127.0.0.1")


def test_reconhece_a_propria_maquina_em_qualquer_sistema(monkeypatch):
    monkeypatch.setattr(firewall, "read_lines", lambda path: [])  # como no Windows, que não tem o /proc
    assert ProtectedIPs().reason("127.0.0.1") == ProtectedIPs().reason("::1") == "é desta própria máquina"


def test_so_a_demo_pode_bloquear_ips_de_documentacao(infrastructure):
    assert ProtectedIPs(demo=True).reason("203.0.113.7") is None
    assert ProtectedIPs(demo=True).reason("192.168.0.77")


def test_firewall_simulado_ipv6_vale_para_o_prefixo(clock):
    simulated = SimulatedFirewall(clock)
    simulated.block("2600:3c01::156", 60)
    assert simulated.is_blocked("2600:3c01::999")
    simulated.unblock("2600:3c01::1")
    assert not simulated.is_blocked("2600:3c01::156")


def test_firewall_simulado_expira(clock):
    simulated = SimulatedFirewall(clock)
    simulated.block("203.0.113.7", 60)
    assert simulated.is_blocked("203.0.113.7")
    clock.advance(61)
    assert not simulated.is_blocked("203.0.113.7")


def test_le_a_rede_desta_maquina():
    """Os leitores de /proc devolvem IPs válidos no formato real do kernel"""
    for ip in firewall.local_addresses() | firewall.default_gateways() | firewall.dns_servers():
        assert normalize_ip(ip) == ip
