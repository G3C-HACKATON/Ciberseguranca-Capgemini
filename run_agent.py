"""Agente autônomo de segurança. Roda sozinho, com ou sem o painel aberto"""
import argparse
import os
import signal
import subprocess
import sys
import time

from config import PROJECT_DIR, Config, ConfigError
from firewall import FirewallError, NftFirewall, SimulatedFirewall
from logger import SecurityLogger
from network_monitor import DecoySensor, DemoSensor, NetworkMonitor, SSHLogSensor
from notification import NotificationSystem
from security_agent import SecurityAgent
from storage import Storage

HEARTBEAT_TIMEOUT = 6


def is_already_running(storage):
    """Dois agentes no mesmo banco agiriam em dobro. Um sinal de vida que avança revela o outro"""
    first = storage.get_state("agent")
    if not first or time.time() - first["time"] > HEARTBEAT_TIMEOUT:
        return False
    time.sleep(3)
    last = storage.get_state("agent")
    return bool(last and last["time"] > first["time"])


def build_sensors(config, agent, logger):
    """Escolhe os sensores do modo. Encenação e detecção real nunca se misturam"""
    if config.mode == "demo":
        return [DemoSensor(agent.submit, agent.firewall.is_blocked, logger)]
    sensors = [SSHLogSensor(agent.submit)]
    if config.decoy_port:
        sensors.append(DecoySensor(agent.submit, config.decoy_port))
    return sensors


def clear_firewall():
    """Botão de emergência: solta todos os IPs e registra a liberação, para que não sejam bloqueados de novo"""
    firewall = NftFirewall()
    firewall.clear()  # vem antes do banco para parar aqui se faltar permissão
    config = Config("proteger")
    if config.database.exists():
        storage = Storage(config.database)
        for block in storage.active_blocks():
            storage.end_block(block["ip"], "removido")
        storage.close()
    firewall.clear()  # um agente em execução pode ter reaplicado algum bloqueio nesse meio-tempo
    print("Todos os bloqueios do agente foram removidos do firewall.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--painel", action="store_true", help="abre também o painel no navegador")
    parser.add_argument("--limpar-firewall", action="store_true", help="remove todos os bloqueios do agente e sai")
    args = parser.parse_args()
    try:
        clear_firewall() if args.limpar_firewall else start(args.painel)
    except ConfigError as e:
        sys.exit(f"Configuração inválida: {e}")
    except FirewallError as e:
        sys.exit(f"O firewall não pôde ser usado: {e}.")


def start(with_panel):
    config = Config()
    if config.mode == "proteger" and os.geteuid() == 0:
        sys.exit("O agente não deve rodar como root. O README mostra como dar a ele só a permissão de rede.")

    storage = Storage(config.database)
    if is_already_running(storage):
        sys.exit("Já existe um agente rodando neste modo.")

    logger = SecurityLogger(config.log_file, console=True)
    firewall = NftFirewall() if config.mode == "proteger" else SimulatedFirewall()
    agent = SecurityAgent(config, logger, storage, firewall, NotificationSystem(config, storage, logger))
    agent.restore_blocks()
    monitor = NetworkMonitor(build_sensors(config, agent, logger), logger)
    agent.sensors = monitor.sensors

    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: agent.stop())

    panel = None
    if with_panel:
        panel = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "main.py"], cwd=PROJECT_DIR,
                                 env={**os.environ, "MODO": config.mode})
    monitor.start()
    try:
        agent.run()
    finally:
        monitor.stop()
        if panel:
            panel.terminate()


if __name__ == "__main__":
    main()
