import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

LEVELS = {
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "success": logging.INFO,
    "info": logging.INFO,
}


class SecurityLogger:
    """Classe para gerenciar logs do sistema de segurança"""

    def __init__(self, log_file, console=False):
        self.logger = logging.getLogger("SecurityMonitor")
        # O logger é único no processo: sem esta checagem, cada nova instância duplicaria as linhas
        if not self.logger.handlers:
            self._setup_logging(Path(log_file), console)

    def _setup_logging(self, log_file, console):
        """Configura o sistema de logs com rotação de arquivos"""
        log_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        handlers = [RotatingFileHandler(log_file, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")]
        if console:
            handlers.append(logging.StreamHandler())
        for handler in handlers:
            handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
            self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)

    def log_activity(self, message, level="info"):
        """Registra uma atividade no log"""
        self.logger.log(LEVELS[level], ("SUCCESS: " if level == "success" else "") + message)


def read_recent_logs(log_file, count=30, max_bytes=32 * 1024):
    """Lê as últimas linhas do log sem carregar o arquivo inteiro"""
    try:
        with open(log_file, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - max_bytes))
            return f.read().decode("utf-8", errors="replace").splitlines()[-count:]
    except FileNotFoundError:
        return []
