import os
import streamlit as st
from dotenv import load_dotenv

class Config:
    """Classe para gerenciar todas as configurações do sistema"""
    
    def __init__(self):
        # Configurar chaves de API
        self._load_env_file()
        self._load_api_keys()
        
    def _load_env_file(self):
        """Carrega para o ambiente as chaves do arquivo .env, que fica fora do Git"""
        env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        load_dotenv(env_file)
    
    def _load_api_keys(self):
        """Carrega as chaves de API das variáveis de ambiente"""
        self.vt_api_key = os.getenv("VT_API_KEY")
        self.abuse_ipdb_key = os.getenv("ABUSE_IPDB_KEY")
        self.telegram_bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
        self.telegram_chat_id = os.getenv("TELEGRAM_CHAT_ID")
        self.discord_webhook = os.getenv("DISCORD_WEBHOOK")
        self.openai_api_key = os.getenv("OPENAI_API_KEY") 
