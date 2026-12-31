"""Agente autônomo de segurança. Roda sozinho, com ou sem o painel aberto"""

import argparse
import os
import signal
import subprocess
import sys
import time

from config import PROJECT_DIR, Config, ConfigError
from evaluation import compare
from firewall import FirewallError, NftFirewall, SimulatedFirewall
from logger import SecurityLogger
from network_monitor import (
    ConnectionSensor,
    DecoySensor,
    DemoSensor,
    NetworkMonitor,
    Sensor,
    SiteLogSensor,
    SSHLogSensor,
)
from notification import NotificationSystem, deliver
from risk import assess, collect_facts, max_block_minutes
from security_agent import SecurityAgent
from storage import Storage
from threat_intelligence import AIUnavailable, ThreatIntelligence

HEARTBEAT_TIMEOUT = 6


def is_already_running(storage: Storage) -> bool:
    """Dois agentes no mesmo banco agiriam em dobro. Um sinal de vida que avança revela o outro"""
    first = storage.get_state("agent")
    if not first or time.time() - first["time"] > HEARTBEAT_TIMEOUT:
        return False
    time.sleep(3)
    last = storage.get_state("agent")
    return bool(last and last["time"] > first["time"])


def build_sensors(config: Config, agent: SecurityAgent, logger: SecurityLogger) -> list[Sensor]:
    """Escolhe os sensores do modo. Encenação e detecção real nunca se misturam"""
    if config.mode == "demo":
        return [DemoSensor(agent.submit, agent.firewall.is_blocked, logger)]
    expected = agent.protected_ips.is_listed
    sensors: list[Sensor] = [
        ConnectionSensor(agent.submit, expected),
        SiteLogSensor(agent.submit, expected, config.site_logs),
        SSHLogSensor(agent.submit),
    ]
    if config.decoy_port:
        sensors.append(DecoySensor(agent.submit, config.decoy_port))
    return sensors


def clear_firewall() -> None:
    """Botão de emergência: solta todos os IPs e registra a liberação, para que não sejam bloqueados de novo"""
    firewall = NftFirewall()
    firewall.clear()  # vem antes do banco para parar aqui se faltar permissão
    if os.geteuid() == 0:
        # Root criaria arquivos WAL do SQLite que o usuário do serviço depois não consegue escrever
        firewall.clear()
        print("Todos os bloqueios do agente foram removidos do firewall.")
        print("Rode de novo sem root para atualizar o banco; senão o agente pode reaplicar os bloqueios.")
        return
    config = Config("proteger")
    if config.database.exists():
        storage = Storage(config.database)
        for block in storage.active_blocks():
            storage.end_block(block["ip"], "removido")
        storage.close()
    firewall.clear()  # um agente em execução pode ter reaplicado algum bloqueio nesse meio-tempo
    print("Todos os bloqueios do agente foram removidos do firewall.")


def check_keys() -> None:
    """Usa cada serviço do .env uma vez, de verdade, para conferir as chaves sem esperar um ataque"""
    config = Config()
    intel = ThreatIntelligence(config)
    brute_force = [
        {"kind": "login_falhou", "time": n, "details": {"user": "root", "known": True, "port": n}} for n in range(12)
    ]
    facts = collect_facts(brute_force)
    score = assess(facts).score
    try:
        decision = intel.decide(facts, score, max_block_minutes(score))
        print(
            f"IA ({config.ai_model}): ok, decidiu {decision.action} em {decision.seconds:.1f} s. "
            f"{decision.justification}"
        )
    except AIUnavailable as e:
        print(f"IA ({config.ai_model}): {e}")
    for name, check in (("VirusTotal", intel.check_virustotal), ("AbuseIPDB", intel.check_abuseipdb)):
        print(f"{name}: {check('8.8.8.8').get('error', 'ok')}")
    for name, result in deliver(config, "✅ Teste do Agente Autônomo de Segurança").items():
        print(f"{name}: {result}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--painel", action="store_true", help="abre também o painel no navegador")
    parser.add_argument("--limpar-firewall", action="store_true", help="remove todos os bloqueios do agente e sai")
    parser.add_argument("--testar-chaves", action="store_true", help="usa cada serviço do .env uma vez e sai")
    parser.add_argument("--avaliar-ia", action="store_true", help="mede os acertos da IA e das regras de reserva e sai")
    args = parser.parse_args()
    try:
        if args.limpar_firewall:
            clear_firewall()
        elif args.testar_chaves:
            check_keys()
        elif args.avaliar_ia:
            for result in compare(ThreatIntelligence(Config())):
                print(result, flush=True)
        else:
            start(args.painel)
    except ConfigError as e:
        sys.exit(f"Configuração inválida: {e}")
    except FirewallError as e:
        sys.exit(f"O firewall não pôde ser usado: {e}.")


def start(with_panel: bool) -> None:
    config = Config()
    if config.mode == "proteger" and os.geteuid() == 0:
        sys.exit("O agente não deve rodar como root. O README mostra como dar a ele só a permissão de rede.")

    storage = Storage(config.database)
    if is_already_running(storage):
        sys.exit("Já existe um agente rodando neste modo.")

    logger = SecurityLogger(config.log_file, console=True)
    firewall = NftFirewall() if config.mode == "proteger" else SimulatedFirewall()
    agent = SecurityAgent(
        config, logger, storage, firewall, NotificationSystem(config, storage, logger), ThreatIntelligence(config)
    )
    agent.restore_blocks()
    monitor = NetworkMonitor(build_sensors(config, agent, logger), logger)
    agent.sensors = monitor.sensors

    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: agent.stop())

    panel = None
    if with_panel:
        panel = subprocess.Popen(
            [sys.executable, "-m", "streamlit", "run", "main.py"],
            cwd=PROJECT_DIR,
            env={**os.environ, "MODO": config.mode},
        )
    monitor.start()
    try:
        agent.run()
    finally:
        monitor.stop()
        if panel:
            panel.terminate()


if __name__ == "__main__":
    main()
