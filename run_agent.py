"""Agente autônomo de segurança. Roda sozinho, com ou sem o painel aberto"""
import argparse
import os
import signal
import subprocess
import sys
import threading
import time

from config import PROJECT_DIR, Config, ConfigError
from firewall import SimulatedFirewall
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--painel", action="store_true", help="abre também o painel no navegador")
    args = parser.parse_args()

    try:
        config = Config()
    except ConfigError as e:
        sys.exit(f"Configuração inválida: {e}")

    storage = Storage(config.database)
    if is_already_running(storage):
        sys.exit("Já existe um agente rodando neste modo.")

    logger = SecurityLogger(config.log_file, console=True)
    agent = SecurityAgent(config, logger, storage, SimulatedFirewall(), NotificationSystem(config, storage, logger))
    monitor = NetworkMonitor(build_sensors(config, agent, logger), logger)
    agent.sensors = monitor.sensors

    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())

    panel = None
    if args.painel:
        panel = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "main.py"], cwd=PROJECT_DIR,
                                 env={**os.environ, "MODO": config.mode})
    monitor.start()
    try:
        agent.run(stop)
    finally:
        monitor.stop()
        if panel:
            panel.terminate()


if __name__ == "__main__":
    main()
