import subprocess
import sys
from types import SimpleNamespace

import pytest

from firewall import FirewallError, NftFirewall

# Rede própria e vazia: dá para alterar o firewall lá dentro sem root e sem tocar no da máquina
ISOLATE = ["unshare", "--net", "--map-current-user", "--keep-caps"]


def can_isolate():
    try:
        return subprocess.run([*ISOLATE, "nft", "list", "ruleset"], capture_output=True, check=False).returncode == 0
    except OSError:
        return False


@pytest.mark.skipif(not can_isolate(), reason="precisa do nft e de permissão para criar redes isoladas")
@pytest.mark.parametrize("scenario", ["firewall", "agent", "flood", "peak", "syn_flood"])
def test_bloqueio_real_em_rede_isolada(launch, tmp_path, scenario):
    process = launch(*ISOLATE, sys.executable, "tests/isolated_network.py", scenario)
    assert process.wait(60) == 0, (tmp_path / "saida.txt").read_text()


@pytest.fixture
def nft(monkeypatch):
    """Um nft de mentira: guarda o que recebeu e responde o que o teste pedir"""
    fake = SimpleNamespace(scripts=[], returncode=0, stderr="", dropped=[], ss_failure=None)

    def run(command, input=None, **kwargs):
        if command[0].endswith("/ss"):
            fake.dropped.append(command[1:])
            if fake.ss_failure:
                raise fake.ss_failure
            return fake
        fake.scripts.append(input)
        if isinstance(fake.stderr, Exception):
            raise fake.stderr
        return fake

    monkeypatch.setattr("shutil.which", lambda name, path: f"/usr/sbin/{name}")
    monkeypatch.setattr(subprocess, "run", run)
    return fake


@pytest.mark.parametrize("text", ["45.33.32.156 }; flush ruleset", "45.33.32.156\nflush ruleset", "$(reboot)"])
def test_nada_alem_de_ip_chega_ao_nft(nft, text):
    for operation in (
        lambda: NftFirewall().block(text, 60),
        lambda: NftFirewall().unblock(text),
        lambda: NftFirewall().is_blocked(text),
        lambda: NftFirewall().restore({text: 60}),
    ):
        with pytest.raises(ValueError):
            operation()
    assert nft.scripts == []


@pytest.mark.parametrize(
    "returncode, stderr, message",
    [
        (1, "netlink: Error: cache initialization failed: Operation not permitted", "permissão de rede"),
        (1, "/dev/stdin:1:1-58: Error: Set is full\nadd element", "Set is full"),
        (1, "", "recusou"),
        (0, subprocess.TimeoutExpired("nft", 10), "não respondeu"),
        (0, OSError("defeito"), "não respondeu"),
    ],
)
def test_falha_vira_explicacao(nft, returncode, stderr, message):
    nft.returncode, nft.stderr = returncode, stderr
    with pytest.raises(FirewallError, match=message):
        NftFirewall().block("45.33.32.156", 60)


def test_sem_o_nft_instalado(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, path: None)
    with pytest.raises(FirewallError, match="não está instalado"):
        NftFirewall().block("45.33.32.156", 60)


@pytest.mark.parametrize("ip, target", [("45.33.32.156", "45.33.32.156"), ("2600:3c01::156", "[2600:3c01::156]")])
def test_bloquear_tambem_derruba_as_conexoes_abertas(nft, ip, target):
    NftFirewall().block(ip, 60)
    assert nft.dropped == [["--tcp", "--numeric", "--kill", "dst", target]]


def test_o_bloqueio_vale_mesmo_que_as_conexoes_abertas_nao_caiam(nft, monkeypatch):
    nft.ss_failure = subprocess.TimeoutExpired("ss", 10)
    NftFirewall().block("45.33.32.156", 60)
    monkeypatch.setattr("shutil.which", lambda name, path: None if name == "ss" else f"/usr/sbin/{name}")
    NftFirewall().block("45.33.32.156", 60)
    assert len(nft.scripts) == 2 and len(nft.dropped) == 1


def test_prazo_quebrado_nunca_vira_zero(nft):
    NftFirewall().block("45.33.32.156", 0.2)
    assert nft.scripts[0].endswith("{ 45.33.32.156 timeout 1s }")


def test_ipv6_bloqueia_o_prefixo_quando_nao_e_o_da_maquina(nft, monkeypatch):
    monkeypatch.setattr("firewall.local_addresses", lambda: {"45.33.32.1"})
    NftFirewall().block("2600:3c01::156", 60)
    assert "2600:3c01::/64 timeout 60s" in nft.scripts[0]


def test_ipv6_nao_bloqueia_o_prefixo_da_propria_maquina(nft, monkeypatch):
    monkeypatch.setattr("firewall.local_addresses", lambda: {"2600:3c01::1"})
    NftFirewall().block("2600:3c01::156", 60)
    assert "2600:3c01::156 timeout 60s" in nft.scripts[0]
    assert "/64" not in nft.scripts[0]
