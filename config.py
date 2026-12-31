import ipaddress
import os
import platform
from pathlib import Path

from dotenv import load_dotenv

PROJECT_DIR = Path(__file__).resolve().parent
MODES = ("demo", "observar", "proteger")

# Medida de evidência: pontos somados por IP dentro da janela, em segundos.
# Cada tabela lista (a partir de quanto, pontos), da evidência mais forte para a mais fraca.
EVIDENCE_WINDOW = 10 * 60
LOGIN_FAILURE_POINTS = ((10, 70), (5, 40), (3, 15))
DECOY_CONTACT_POINTS = ((3, 70), (1, 40))
OPEN_CONNECTION_POINTS = ((150, 70), (50, 40))  # abertas ao mesmo tempo
IDLE_CONNECTION_POINTS = ((10, 70), (1, 40))  # as que lotam um serviço sem completar um pedido
REQUEST_POINTS = ((100, 70), (30, 40))  # por segundo
DISTRIBUTED_POINTS = ((10, 30),)  # IPs na mesma enxurrada
# Injeção de SQL sozinha não chega a 70: bloquear o IP inteiro por um GET puniria CGNAT e vítimas induzidas
SQL_INJECTION_POINTS = ((1, 40),)
UNKNOWN_USER_POINTS = ((3, 20),)
WATCHED_BEFORE_POINTS = 20
PREVIOUS_BLOCK_POINTS = 20
DURING_DDOS_POINTS = 20  # só para quem tenta invadir: quem visita o site não tem culpa do ataque dos outros
ABUSEIPDB_POINTS = ((75, 20),)  # a fonte recomenda agir a partir de 75% de confiança
VIRUSTOTAL_POINTS = ((3, 10),)
MEDIUM_SCORE = 40
HIGH_SCORE = 70

# Durações, em minutos. Todo bloqueio expira: assim um erro se corrige sem ninguém intervir.
WATCH_MINUTES = 24 * 60
MIN_BLOCK_MINUTES = 5
MAX_BLOCK_MINUTES = ((HIGH_SCORE, 7 * 24 * 60), (MEDIUM_SCORE, 24 * 60), (0, 60))
RULE_BLOCK_MINUTES = 60
RULE_REPEAT_BLOCK_MINUTES = 24 * 60


class ConfigError(ValueError):
    """Valor inválido no .env"""


class Config:
    """Classe para gerenciar todas as configurações do sistema"""

    def __init__(self, mode: str | None = None) -> None:
        load_dotenv(PROJECT_DIR / ".env")
        self._load_api_keys()
        self._load_settings(mode)

    def _load_api_keys(self) -> None:
        """Carrega as chaves de API das variáveis de ambiente"""
        self.vt_api_key = os.getenv("VT_API_KEY")
        self.abuse_ipdb_key = os.getenv("ABUSE_IPDB_KEY")
        self.telegram_bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
        self.telegram_chat_id = os.getenv("TELEGRAM_CHAT_ID")
        self.discord_webhook = os.getenv("DISCORD_WEBHOOK")
        self.openai_api_key = os.getenv("OPENAI_API_KEY")

    def _load_settings(self, mode: str | None) -> None:
        """Carrega e valida o comportamento do agente"""
        self.mode = (mode or os.getenv("MODO") or "demo").strip().lower()
        if self.mode not in MODES:
            raise ConfigError(f"MODO deve ser um destes: {', '.join(MODES)}. Está como '{self.mode}'.")

        if self.mode != "demo" and platform.system() != "Linux":
            raise ConfigError(f"o modo '{self.mode}' só funciona no Linux. Neste sistema, use MODO=demo.")

        self.ai_model = (os.getenv("IA_MODELO") or "gpt-6-luna").strip()
        self.ai_max_per_hour = self._number("IA_MAX_POR_HORA", 600, 10_000)
        self.demo_alerts = self._flag("ALERTAS_NA_DEMO")
        self.decoy_port = self._number("PORTA_ISCA", 2222, 65535)
        self.allow_lan_block = self._flag("BLOQUEAR_REDE_LOCAL")
        self.site_logs = self._list("LOG_DO_SITE")
        self.protected_ips = self._list("IPS_PROTEGIDOS")
        for item in self.protected_ips:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                raise ConfigError(f"IPS_PROTEGIDOS tem um valor inválido: '{item}'.") from None

        folder = Path(os.getenv("PASTA_DADOS") or PROJECT_DIR)
        # Um banco e um log por modo: bloqueio encenado ou simulado nunca se confunde com um real
        self.database = folder / "dados" / f"{self.mode}.db"
        self.log_file = folder / "logs" / f"{self.mode}.log"

    @staticmethod
    def _number(name: str, default: int, maximum: int) -> int:
        text = (os.getenv(name) or str(default)).strip()
        if not text.isdecimal() or int(text) > maximum:
            raise ConfigError(f"{name} deve ser um número de 0 a {maximum}. Está como '{text}'.")
        return int(text)

    @staticmethod
    def _list(name: str) -> list[str]:
        return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]

    @staticmethod
    def _flag(name: str) -> bool:
        value = (os.getenv(name) or "nao").strip().lower()
        if value not in ("sim", "nao", "não"):
            raise ConfigError(f"{name} deve ser 'sim' ou 'nao'. Está como '{value}'.")
        return value == "sim"
