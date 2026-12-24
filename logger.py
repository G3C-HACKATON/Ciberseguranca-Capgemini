import logging
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

import streamlit as st

LOG_DIR = Path(__file__).resolve().parent / "logs"

LEVELS = {
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "success": logging.INFO,
    "info": logging.INFO,
}


class SecurityLogger:
    """Classe para gerenciar logs do sistema de segurança"""

    def __init__(self, log_dir=LOG_DIR):
        self.log_file = Path(log_dir) / "security_monitor.log"
        self.logger = self._setup_logging()

    def _setup_logging(self):
        """Configura o sistema de logs com rotação de arquivos"""
        logger = logging.getLogger("SecurityMonitor")
        # O logger é único no processo: sem esta checagem, cada recarga da página duplicaria as linhas
        if logger.handlers:
            return logger

        self.log_file.parent.mkdir(exist_ok=True)
        handler = RotatingFileHandler(self.log_file, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        return logger

    def log_activity(self, message, level="info"):
        """Registra atividade tanto na interface quanto no arquivo de log"""
        prefix = "SUCCESS: " if level == "success" else ""
        self.logger.log(LEVELS[level], prefix + message)

        entry = {"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "message": message, "level": level}
        history = st.session_state.get("activity_log", [])
        st.session_state.activity_log = (history + [entry])[-100:]

    def get_recent_logs(self, count=10):
        """Retorna os logs mais recentes"""
        return st.session_state.get("activity_log", [])[-count:]
