"""Cenários com o firewall real. Só roda dentro de uma rede isolada: veja test_nftables.py.

De um lado fica "a casa", onde o agente trabalha. Do outro, "a rua", que faz o papel da internet.
"""

import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

from firewall import NftFirewall
from storage import Storage
from traffic import read_services

HOME, ATTACKER, NEIGHBOR = "45.33.32.1", "45.33.32.156", "45.33.32.157"
HOME6, ATTACKER6 = "2600:3c01::1", "2600:3c01::156"
BOTS = [f"45.33.32.{n}" for n in range(180, 210)]
PORT = 2222

# Programas que rodam do lado da rua. Os dois primeiros argumentos são o endereço da casa e a porta
VISIT = """
import socket, sys
socket.create_connection((sys.argv[1], int(sys.argv[2])), 0.5, (sys.argv[3], 0))
"""
BROWSE = r"""
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), 1, (sys.argv[3], 0)) as site:
    site.sendall(b"GET / HTTP/1.0\r\n\r\n")
    sys.exit(not site.recv(64))
"""
OCCUPY = r"""
import socket, sys, time
request, live = sys.argv[4].encode(), {source: [] for source in sys.argv[5:]}
unfinished, last_piece = request and not request.endswith(b"\r\n\r\n"), time.time()
def waiting(connection):
    try:
        if drip:
            connection.send(b"a: 1\r\n")
        connection.recv(1024)
    except BlockingIOError:
        return True
    except OSError:
        pass
    connection.close()
while True:
    drip = unfinished and time.time() - last_piece > 1
    last_piece = time.time() if drip else last_piece
    for source, opened in live.items():
        opened[:] = filter(waiting, opened)
        for _ in range(min(3, int(sys.argv[3]) - len(opened))):  # aos poucos, para haver lugar para todos
            try:
                opened.append(socket.create_connection((sys.argv[1], int(sys.argv[2])), 0.1, (source, 0)))
                opened[-1].sendall(request)
                opened[-1].setblocking(False)
            except OSError:
                break
    time.sleep(0.05)
"""
KNOCK = """
import socket, sys, time
while True:
    for source in sys.argv[3:]:
        with socket.socket() as connection:
            connection.bind((source, 0))
            connection.setblocking(False)
            connection.connect_ex((sys.argv[1], int(sys.argv[2])))
    time.sleep(0.005)
"""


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
            *(f"ip addr add {bot}/24 dev rua" for bot in BOTS),
            "ip link set rua up",
            prefix=self._enter,
        )

    @staticmethod
    def _run(*commands, prefix=()):
        for command in commands:
            subprocess.run([*prefix, *command.split()], check=True)

    def _start(self, code, home, *args, **options):
        command = [*self._enter, sys.executable, "-c", code, home, str(PORT), *args]
        return subprocess.Popen(command, stderr=subprocess.DEVNULL, **options)

    def visit(self, source):
        """Tenta se conectar à casa a partir deste IP e diz se conseguiu"""
        return self._start(VISIT, HOME6 if ":" in source else HOME, source).wait() == 0

    def browse(self, source):
        """Pede uma página ao site da casa e diz se ela veio"""
        return self._start(BROWSE, HOME, source).wait() == 0

    def occupy(self, sources, connections, request=""):
        """Mantém tantas conexões a partir de cada IP e reabre as que acabam.

        Sem pedido algum, é um TCP flood. Com um pedido sem fim, é um Slowloris: manda mais um pedaço a cada segundo.
        """
        return self._start(OCCUPY, HOME6 if ":" in sources[0] else HOME, str(connections), request, *sources)

    def knock(self, sources):
        """Pede conexões sem parar e ignora as respostas da casa: nenhuma se completa, como em um SYN flood"""
        rules = f"""
            add table ip rua
            add chain ip rua chegada {{ type filter hook input priority 0; }}
            add rule ip rua chegada ip daddr {{ {", ".join(sources)} }} tcp flags & (syn | ack) == (syn | ack) drop
        """
        subprocess.run([*self._enter, "nft", "-f", "-"], input=rules, text=True, check=True)
        return self._start(KNOCK, HOME, *sources)

    def close(self):
        self._process.kill()


def wait_for(condition):
    for _ in range(100):
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError("não aconteceu a tempo")


def visitors():
    """Quantas conexões cada IP mantém com a casa"""
    return sum((service.visitors for service in read_services().values()), Counter())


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

    firewall.block(ATTACKER, 100)
    firewall.block(ATTACKER6, 100)
    assert not street.visit(ATTACKER) and not street.visit(ATTACKER6)
    firewall.unblock(ATTACKER, ATTACKER6)
    firewall.unblock(ATTACKER, ATTACKER6)  # repetir não é erro
    assert street.visit(ATTACKER) and street.visit(ATTACKER6)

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

    clients = [street.occupy([source], 5) for source in (ATTACKER, ATTACKER6, NEIGHBOR)]
    wait_for(lambda: all(visitors()[source] >= 5 for source in (ATTACKER, ATTACKER6, NEIGHBOR)))
    firewall.block(ATTACKER, 100)
    firewall.block(ATTACKER6, 100)
    assert set(visitors()) == {NEIGHBOR}, "bloquear deveria derrubar o que já estava aberto"
    for client in clients:
        client.kill()
    server.close()


def check_agent(street):
    """O agente inteiro: detecta, decide e bloqueia sem ninguém intervir"""
    environment = {**os.environ, "MODO": "proteger", "PORTA_ISCA": str(PORT)}
    command = [sys.executable, "run_agent.py"]
    storage = Storage(Path(os.environ["PASTA_DADOS"]) / "dados" / "proteger.db")
    firewall = NftFirewall()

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


def open_small_site(queue, seconds_per_page=0):
    """Um site como o Apache: atende vinte por vez, e os outros esperam em uma fila com tantos lugares"""
    server = socket.create_server(("", PORT), family=socket.AF_INET6, dualstack_ipv6=True, backlog=queue)

    def attend():
        while True:
            connection = server.accept()[0]
            with connection, contextlib.suppress(OSError):
                connection.settimeout(5)
                request = b""
                while not request.endswith(b"\r\n\r\n"):
                    piece = connection.recv(1024)
                    if not piece:
                        break
                    request += piece
                else:
                    time.sleep(seconds_per_page)
                    connection.sendall(b"HTTP/1.0 200 OK\r\n\r\nola")

    for _ in range(20):
        threading.Thread(target=attend, daemon=True).start()


def start_agent():
    environment = {**os.environ, "MODO": "proteger", "PORTA_ISCA": "0"}
    agent = subprocess.Popen([sys.executable, "run_agent.py"], cwd=PROJECT, env=environment)
    return agent, Storage(Path(os.environ["PASTA_DADOS"]) / "dados" / "proteger.db")


def check_flood(street):
    """Um ataque distribuído (DDoS) tira o site do ar. O agente é ligado, e o site volta com o ataque ainda em curso.

    Metade dos robôs fica calada, e a outra metade faz pedidos que nunca terminam. Cada um consegue poucas conexões,
    porque o site não tem lugar para mais. Contar por IP não bastaria.
    """
    open_small_site(queue=400)
    assert street.browse(NEIGHBOR)
    attacks = [street.occupy(BOTS[::2], 40), street.occupy(BOTS[1::2], 40, "GET / HTTP/1.0\r\n")]
    wait_for(lambda: visitors().total() >= 400)
    assert not street.browse(NEIGHBOR), "o ataque deveria ter derrubado o site"
    assert max(visitors().values()) < 50

    agent, storage = start_agent()
    wait_for(lambda: {block["ip"] for block in storage.active_blocks()} == set(BOTS))
    assert street.browse(NEIGHBOR), "o site deveria ter voltado"
    assert not set(visitors()) & set(BOTS)
    alerts = storage.recent_alerts()
    assert len(alerts) == 1 and "ataque conjunto de" in alerts[0]["message"]
    for attack in attacks:
        assert attack.poll() is None, "o ataque deveria continuar"
        attack.kill()
    agent.terminate()
    assert agent.wait(10) == 0


def check_peak(street):
    """Um pico de visitas também lota o site. Como todos pedem uma página, ninguém é acusado.

    Nem depois, quando eles estão lendo e só restam as conexões que o navegador deixa de reserva, sem pedir nada.
    """
    open_small_site(queue=100, seconds_per_page=0.2)
    agent, storage = start_agent()
    sensors = lambda: (storage.get_state("agent") or {"sensors": {}})["sensors"]
    for request in ("GET / HTTP/1.0\r\n\r\n", ""):
        crowd = street.occupy(BOTS, 12, request)
        wait_for(lambda: visitors().total() >= 100)
        wait_for(lambda: sensors().get("conexões abertas") == f"serviço lotado na porta {PORT}")
        time.sleep(3)  # tempo de sobra para acusar alguém: no ataque, basta um segundo
        assert sensors()["conexões abertas"].startswith("serviço lotado") and crowd.poll() is None
        assert not storage.recent_decisions()
        crowd.kill()
    agent.terminate()
    assert agent.wait(10) == 0


def check_syn_flood(street):
    """Num SYN flood ninguém completa a conexão, e a origem pode ser falsa. O agente avisa e não bloqueia ninguém.

    Quem mantém o site no ar é o Linux. Com a proteção dele desligada, o site cai, e o aviso diz como ligá-la.
    """
    open_small_site(queue=128)
    agent, storage = start_agent()
    assert street.browse(NEIGHBOR)
    attack = street.knock(BOTS)
    wait_for(storage.recent_alerts)
    assert "está contendo" in storage.recent_alerts()[0]["message"]
    assert street.browse(NEIGHBOR), "o Linux deveria manter o site no ar"

    Path("/proc/sys/net/ipv4/tcp_syncookies").write_text("0")  # vale só para esta rede isolada
    wait_for(lambda: len(storage.recent_alerts()) == 2)
    assert "tcp_syncookies=1" in storage.recent_alerts()[0]["message"]
    assert not street.browse(NEIGHBOR), "sem a proteção, o site deveria ter caído"
    assert attack.poll() is None and not storage.recent_decisions()
    attack.kill()
    agent.terminate()
    assert agent.wait(10) == 0


SCENARIOS = {
    "firewall": check_firewall,
    "agent": check_agent,
    "flood": check_flood,
    "peak": check_peak,
    "syn_flood": check_syn_flood,
}

if __name__ == "__main__":
    # Os cenários apagam regras do firewall e desligam proteções. Uma rede recém-isolada só tem a interface "lo"
    assert [name for _, name in socket.if_nameindex()] == ["lo"], "só em rede isolada: use o test_nftables.py"
    simulated_internet = Street()
    try:
        SCENARIOS[sys.argv[1]](simulated_internet)
    finally:
        simulated_internet.close()
