import streamlit as st

from config import Config, ConfigError
from front import SecurityUI
from storage import Storage
from threat_intelligence import ThreatIntelligence


@st.cache_resource
def load_ui() -> SecurityUI:
    """Uma única conexão com o banco, reaproveitada entre recarregamentos e abas"""
    config = Config()
    return SecurityUI(config, Storage(config.database), ThreatIntelligence(config))


st.set_page_config(page_title="Agente Autônomo de Segurança", page_icon="🛡️", layout="wide")
try:
    load_ui().run()
except ConfigError as e:
    st.error(f"Configuração inválida: {e}")
