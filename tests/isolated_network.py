"""Cenários com o firewall real. Só roda dentro de uma rede isolada: veja test_nftables.py.

De um lado fica "a casa", onde o agente trabalha. Do outro, "a rua", que faz o papel da internet.
"""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from firewall import NftFirewall
from storage import Storage

HOME, ATTACKER, NEIGHBOR = "45.33.32.1", "45.33.32.156", "45.33.32.157"
HOME6, ATTACKER6 = "2600:3c01::1", "2600:3c01::156"
PORT = 2222


class Street:
    """A internet de mentira, em uma segunda rede ligada à casa por um cabo virtual"""

    def __init__(self):
        self._process = subprocess.Popen(
            ["unshare", "--net", "sh", "-c", "echo pronto; exec sleep 60"], stdout=subprocess.PIPE
        )
        self._process.stdout.readline()
        self._run(
            "ip link set lo up",
            "ip link add casa type veth peer name rua",
            f"ip link set rua netns {self._process.pid}",
            f"ip addr add {HOME}/24 dev casa",
            f"ip addr add {HOME6}/64 dev casa nodad",
            "ip link set casa up",
        )
        self._enter = ["nsenter", "--net", f"--target={self._process.pid}"]
        self._run(
            f"ip addr add {ATTACKER}/24 dev rua",
            f"ip addr add {NEIGHBOR}/24 dev rua",
            f"ip addr add {ATTACKER6}/64 dev rua nodad",
            "ip link set rua up",
            prefix=self._enter,
        )

    @staticmethod
    def _run(*commands, prefix=()):
        for command in commands:
            subprocess.run([*prefix, *command.split()], check=True)

    def visit(self, source):
        """Tenta se conectar à casa a partir deste IP e diz se conseguiu"""
        code = "import socket, sys; socket.create_connection((sys.argv[2], int(sys.argv[3])), 0.5, (sys.argv[1], 0))"
        home = HOME6 if ":" in source else HOME
        return (
            subprocess.run(
                [*self._enter, sys.executable, "-c", code, source, home, str(PORT)], stderr=subprocess.DEVNULL
            ).returncode
            == 0
        )

    def close(self):
        self._process.kill()


def check_firewall(street):
    """Cada operação do firewall, comprovada por conexões de verdade"""
    server = socket.create_server(("", PORT), family=socket.AF_INET6, dualstack_ipv6=True)
    firewall = NftFirewall()
    assert street.visit(ATTACKER) and street.visit(ATTACKER6)

    firewall.block(ATTACKER, 100)
    firewall.block(ATTACKER, 2)  # um novo prazo substitui o anterior
    assert firewall.is_blocked(ATTACKER) and not street.visit(ATTACKER)
    assert street.visit(NEIGHBOR), "só o atacante deveria ser barrado"
    time.sleep(2)
    assert street.visit(ATTACKER) and not firewall.is_blocked(ATTACKER), "o kernel deveria ter liberado sozinho"

    firewall.block(ATTACKER6, 100)
    assert not street.visit(ATTACKER6)
    firewall.unblock(ATTACKER6)
    firewall.unblock(ATTACKER6)  # repetir não é erro
    assert street.visit(ATTACKER6)

    firewall.block(ATTACKER, 100)
    firewall.restore({NEIGHBOR: 100})
    assert street.visit(ATTACKER) and not street.visit(NEIGHBOR), "deveria restar só o que foi restaurado"

    subprocess.run(["nft", "flush", "ruleset"], check=True)  # como faz o reinício do serviço nftables
    assert not firewall.is_blocked(NEIGHBOR)
    firewall.block(ATTACKER, 100)
    assert not street.visit(ATTACKER), "a tabela deveria ter sido recriada"

    firewall.clear()
    firewall.clear()
    assert street.visit(ATTACKER)
    server.close()


def check_agent(street):
    """O agente inteiro: detecta, decide e bloqueia sem ninguém intervir"""
    environment = {**os.environ, "MODO": "proteger", "PORTA_ISCA": str(PORT)}
    command = [sys.executable, "run_agent.py"]
    storage = Storage(Path(os.environ["PASTA_DADOS"]) / "dados" / "proteger.db")
    firewall = NftFirewall()

    def wait_for(condition):
        for _ in range(100):
            if condition():
                return
            time.sleep(0.1)
        raise AssertionError("não aconteceu a tempo")

    def start(**changes):
        process = subprocess.Popen(command, cwd=PROJECT, env={**environment, **changes})
        wait_for(lambda: "na porta" in (storage.get_state("agent") or {"sensors": {}})["sensors"].get("porta-isca", ""))
        return process

    def finish(process):
        process.terminate()
        assert process.wait(10) == 0

    agent = start()
    for _ in range(3):
        assert street.visit(ATTACKER)
    wait_for(lambda: storage.active_block(ATTACKER))
    assert not street.visit(ATTACKER) and street.visit(NEIGHBOR)
    assert storage.recent_decisions(1, ATTACKER)[0]["outcome"] == "bloqueado por 1h"

    subprocess.run(["nft", "flush", "ruleset"], check=True)  # outro programa apaga as regras
    assert street.visit(ATTACKER)
    wait_for(lambda: firewall.is_blocked(ATTACKER))
    finish(agent)
    assert firewall.is_blocked(ATTACKER), "o bloqueio deveria valer mesmo com o agente parado"

    subprocess.run(["nft", "flush", "ruleset"], check=True)  # como depois de reiniciar a máquina
    agent = start()
    assert not street.visit(ATTACKER), "o bloqueio deveria ter sido reaplicado"
    finish(agent)

    finish(start(IPS_PROTEGIDOS=ATTACKER))
    assert not firewall.is_blocked(ATTACKER) and not storage.active_blocks(), "protegido depois, deveria ser liberado"

    storage.add_block(NEIGHBOR, 100, "ativo", "regras", "teste")
    firewall.block(NEIGHBOR, 100)
    subprocess.run([*command, "--limpar-firewall"], cwd=PROJECT, env=environment, check=True)
    assert not firewall.is_blocked(NEIGHBOR) and not storage.active_blocks()


if __name__ == "__main__":
    simulated_internet = Street()
    try:
        {"firewall": check_firewall, "agent": check_agent}[sys.argv[1]](simulated_internet)
    finally:
        simulated_internet.close()
