import streamlit as st

from firewall import ProtectedIPError, ProtectedIPs, SimulatedFirewall, normalize_ip

BLOCK_SECONDS = 60 * 60


class SecurityAgent:
    """Classe principal de agente de segurança que coordena ações de defesa"""

    def __init__(self, config, logger, threat_intel, notification_system):
        self.config = config
        self.logger = logger
        self.threat_intel = threat_intel
        self.notification_system = notification_system
        self.firewall = SimulatedFirewall()
        self.protected_ips = ProtectedIPs(demo=True)

        if "blocked_ips" not in st.session_state:
            st.session_state.blocked_ips = set()
        if "monitored_ips" not in st.session_state:
            st.session_state.monitored_ips = set()
        if "threat_stats" not in st.session_state:
            st.session_state.threat_stats = {"high": 0, "medium": 0, "low": 0}

    def analyze_threat(self, threat_data):
        """Analisa uma ameaça detectada e toma ações apropriadas"""
        ip = threat_data["ip"]
        risk_level = threat_data["risk_level"]

        if ip in st.session_state.blocked_ips:
            self.logger.log_activity(f"IP {ip} já está bloqueado. Ignorando nova ameaça.", "warning")
            return

        st.session_state.threat_stats[risk_level] += 1

        if risk_level == "high":
            self.block_ip(ip)
            self.notification_system.send_notification(
                f"Alerta de Segurança: IP {ip} bloqueado automaticamente (Ameaça de alto risco)", "alta")
        elif risk_level == "medium":
            self.monitor_ip(ip)
            self.notification_system.send_notification(
                f"Alerta de Segurança: IP {ip} colocado em monitoramento (Ameaça de risco médio)", "média")
        else:
            self.logger.log_activity(f"Ameaça de baixo risco registrada: {ip}", "info")

    def monitor_ip(self, ip):
        """Adiciona um IP ao monitoramento contínuo"""
        st.session_state.monitored_ips.add(ip)
        self.logger.log_activity(f"👁️ IP {ip} em monitoramento", "warning")

    def block_ip(self, ip):
        """Bloqueia um IP. Só o registra como bloqueado depois que o firewall confirmar"""
        ip = normalize_ip(ip)
        reason = self.protected_ips.reason(ip)
        if reason:
            raise ProtectedIPError(f"{ip} não pode ser bloqueado: {reason}")

        self.firewall.block(ip, BLOCK_SECONDS)
        st.session_state.blocked_ips.add(ip)
        self.logger.log_activity(f"🛡️ IP {ip} bloqueado (firewall {self.firewall.name})", "success")
