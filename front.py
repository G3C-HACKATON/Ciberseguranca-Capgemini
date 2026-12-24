import streamlit as st
import pandas as pd
import plotly.express as px
import time
from datetime import datetime
import random

from firewall import DEMO_NETWORKS, normalize_ip

class SecurityUI:
    """Classe para gerenciar a interface do usuário do sistema de segurança"""
    
    def __init__(self, config, logger, network_monitor, security_agent, threat_intel):
        self.config = config
        self.logger = logger
        self.network_monitor = network_monitor
        self.security_agent = security_agent
        self.threat_intel = threat_intel
    
    def run(self):
        """Iniciar a interface Streamlit"""
        # Configurações da página
        st.set_page_config(page_title="Agente Autônomo de Segurança", layout="wide")
        
        # Inicializar estado da sessão
        self._initialize_session_state()
        
        # Simulação automática de ataques
        self._auto_simulate_attack()
        
        # Renderizar componentes da UI
        self._render_header()
        self._render_metrics()
        self._render_logs()
        self._render_sidebar()
        self._render_threat_intelligence()
        
        # Atualização automática a cada 5 segundos
        time.sleep(5)  # Esperar 5 segundos
        st.rerun()  # Atualizar a página automaticamente
    
    def _initialize_session_state(self):
        """Inicializa todos os estados da sessão diretamente"""
        if "blocked_ips" not in st.session_state:
            st.session_state.blocked_ips = set()
        if "threat_stats" not in st.session_state:
            st.session_state.threat_stats = {'high': 0, 'medium': 0, 'low': 0}
        if "activity_log" not in st.session_state:
            st.session_state.activity_log = []
        if "monitoring_active" not in st.session_state:
            st.session_state.monitoring_active = True
        if "monitoring_cycles" not in st.session_state:
            st.session_state.monitoring_cycles = 0
        if "last_attack_time" not in st.session_state:
            st.session_state.last_attack_time = 0
    
    def _auto_simulate_attack(self):
        """Simulação automática de ataques"""
        current_time = time.time()
        
        # Verificar se é o primeiro carregamento da página
        first_load = False
        if "last_page_load" not in st.session_state:
            st.session_state.last_page_load = current_time
            first_load = True
            
        # Simular ataques em sequência no primeiro carregamento
        if first_load:
            # Gerar 3 ataques iniciais (1 de cada tipo)
            self._simulate_attack("high")
            self._simulate_attack("medium")
            self._simulate_attack("low")
            st.session_state.last_attack_time = current_time
            
        # Realizar ciclo de monitoramento a cada 10 segundos
        if "last_monitoring_time" not in st.session_state:
            st.session_state.last_monitoring_time = 0
            
        if current_time - st.session_state.last_monitoring_time >= 10:
            self.network_monitor.start_monitoring()
            st.session_state.last_monitoring_time = current_time
            
        # Simular um ataque a cada 7 segundos
        if current_time - st.session_state.last_attack_time >= 7:
            self._simulate_attack()
            st.session_state.last_attack_time = current_time
    
    def _simulate_attack(self, risk_level=None):
        """Simula um ataque. Usa IPs reservados para documentação, que não pertencem a ninguém"""
        risk_level = risk_level or random.choice(["high", "medium", "low"])
        risk_text, log_type, threat_types = {
            "high": ("ALTO", "error", ["Ataque de Força Bruta", "Execução de Código Remoto", "Injeção de SQL"]),
            "medium": ("MÉDIO", "warning", ["Atividade de Rede Suspeita", "Transferência Incomum de Dados"]),
            "low": ("BAIXO", "info", ["Atividade Incomum", "Tentativa de Login de Nova Localização"]),
        }[risk_level]
        ip = str(random.choice(DEMO_NETWORKS)[random.randint(1, 254)])

        self.logger.log_activity(f"⚠️ ATAQUE SIMULADO: {random.choice(threat_types)} de {ip} - Risco {risk_text}", log_type)
        self.security_agent.analyze_threat({"ip": ip, "risk_level": risk_level})
    
    def _render_logs(self):
        """Renderiza seção de logs"""
        st.subheader("📝 Logs em Tempo Real")
        log_container = st.empty()
        
        # Mostrar logs recentes
        logs = self.logger.get_recent_logs(30)
        log_text = "\n".join([f"{log['timestamp']} - {log['message']}" for log in logs])
        log_container.text_area("Últimos 30 logs", log_text, height=400)
    
    def _render_header(self):
        """Renderiza o cabeçalho da aplicação"""
        st.title("🤖 Agente Autônomo de Segurança Cibernética")
        st.info("Modo demonstração: os ataques são simulados e o firewall da máquina não é alterado.")

        if st.checkbox("📊 Mostrar Controles Manuais", value=False):
            col1, col2 = st.columns(2)
            if col1.button("🔄 Forçar Ciclo de Monitoramento", width="stretch"):
                self.network_monitor.start_monitoring()
            if col2.button("⚠️ Forçar Detecção de Ameaça", width="stretch"):
                self._simulate_attack()
    
    def _render_metrics(self):
        """Renderiza métricas principais"""
        col1, col2, col3 = st.columns(3)
        col1.metric("IPs Bloqueados", len(st.session_state.blocked_ips))
        col2.metric("IPs em Monitoramento", len(st.session_state.get("monitored_ips", set())))
        col3.metric("Ciclos de Monitoramento", st.session_state.get("monitoring_cycles", 0))
        
        # Adicionar gráfico opcional se houver dados suficientes
        if st.session_state.threat_stats["high"] > 0 or st.session_state.threat_stats["medium"] > 0 or st.session_state.threat_stats["low"] > 0:
            data = {
                "Tipo": ["Alto", "Médio", "Baixo"],
                "Quantidade": [
                    st.session_state.threat_stats["high"],
                    st.session_state.threat_stats["medium"],
                    st.session_state.threat_stats["low"]
                ]
            }
            df = pd.DataFrame(data)
            fig = px.pie(df, values="Quantidade", names="Tipo", title="Distribuição de Ameaças")
            st.plotly_chart(fig, width="stretch")
    
    def _render_sidebar(self):
        """Renderiza a barra lateral com informações essenciais"""
        st.sidebar.title("Sistema Autônomo Ativo")
        
        # Status do sistema
        if st.session_state.get('monitoring_active', False):
            st.sidebar.success("Sistema de Monitoramento Ativo")
        else:
            st.sidebar.warning("Sistema de Monitoramento Inativo")
        
        # Lista de IPs Monitorados
        if st.session_state.get('monitored_ips'):
            st.sidebar.subheader("IPs Monitorados")
            for ip in st.session_state.monitored_ips:
                st.sidebar.text(f"• {ip}")
        
        # Lista de IPs Bloqueados
        if st.session_state.get('blocked_ips'):
            st.sidebar.subheader("IPs Bloqueados")
            for ip in st.session_state.blocked_ips:
                st.sidebar.text(f"• {ip}")
    
    def _render_threat_intelligence(self):
        """Renderiza seção de inteligência de ameaças"""
        st.subheader("🔍 Inteligência de Ameaças")
        ip_to_check = st.text_input("Buscar informações de IP")
        if ip_to_check and st.button("Pesquisar"):
            try:
                self._display_threat_intelligence(normalize_ip(ip_to_check))
            except ValueError:
                st.error("Digite um endereço IP válido, como 203.0.113.10.")
    
    def _display_threat_intelligence(self, ip):
        """Exibe informações de inteligência de ameaças na interface"""
        vt_data = self.threat_intel.check_virustotal(ip)
        abuse_data = self.threat_intel.check_abuseipdb(ip)
        st.subheader(f"Reputação de {ip}: {self.threat_intel.analyze_threat_intelligence(vt_data, abuse_data)}")

        col1, col2 = st.columns(2)
        with col1:
            st.write("**VirusTotal**")
            if "error" in vt_data:
                st.warning(vt_data["error"])
            else:
                st.metric("Detecções Maliciosas", vt_data["malicious"])
                st.metric("Detecções Suspeitas", vt_data["suspicious"])
        with col2:
            st.write("**AbuseIPDB**")
            if "error" in abuse_data:
                st.warning(abuse_data["error"])
            else:
                st.metric("Confiança de Abuso", f"{abuse_data['abuse_confidence_score']}%")
                st.metric("Total de Relatórios", abuse_data["total_reports"])
