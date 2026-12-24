from typing import Any

import requests

from config import Config
from logger import SecurityLogger
from quota import Quota
from risk import Decision
from storage import Storage

REQUEST_TIMEOUT = 5
ALERTS_PER_MINUTE = 10

FAILURES = {
    400: "destino não encontrado",
    401: "credencial recusada",
    403: "sem permissão para enviar",
    404: "credencial recusada",
    429: "mensagens demais em pouco tempo",
}


def deliver(config: Config, message: str) -> dict[str, str]:
    """Envia aos canais configurados no .env. Devolve, para cada um, "enviado" ou o motivo da falha"""
    delivery: dict[str, str] = {}
    if config.telegram_bot_token:
        delivery["Telegram"] = _send_telegram(config, message)
    if config.discord_webhook:
        delivery["Discord"] = _send_discord(config.discord_webhook, message)
    return delivery


def _send_telegram(config: Config, message: str) -> str:
    if not config.telegram_chat_id:
        return "falta o TELEGRAM_CHAT_ID no .env"
    url = f"https://api.telegram.org/bot{config.telegram_bot_token}/sendMessage"
    return _post(url, {"chat_id": config.telegram_chat_id, "text": message})


def _send_discord(webhook: str, message: str) -> str:
    # Sem menções: um alerta não deve notificar o servidor inteiro
    return _post(webhook, {"content": message, "allowed_mentions": {"parse": []}})


def _post(url: str, body: dict[str, Any]) -> str:
    # O endereço contém a credencial: nenhuma mensagem de erro pode incluí-lo
    try:
        response = requests.post(url, json=body, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as e:
        return f"sem resposta ({type(e).__name__})"
    if response.ok:
        return "enviado"
    return FAILURES.get(response.status_code, f"erro HTTP {response.status_code}")


class NotificationSystem:
    """Avisa sobre ameaças. Nenhum alerta pede aprovação: a resposta já foi executada"""

    def __init__(self, config: Config, storage: Storage, logger: SecurityLogger) -> None:
        self.config = config
        self.storage = storage
        self.logger = logger
        self._quota = Quota(ALERTS_PER_MINUTE, 60)

    def notify_threat(self, ip: str, decision: Decision, outcome: str, attackers: int = 1) -> None:
        """Avisa o que foi decidido sobre um IP"""
        author = "regras de reserva"
        if decision.author == "ia":
            author = f"IA, com {decision.confidence}% de confiança"
        crowd = f" (ataque conjunto de {attackers} IPs)" if attackers > 1 else ""
        message = (
            f"🚨 {ip}: {decision.attack_type}{crowd}\n"
            f"Ação: {outcome}\n"
            f"Decidido por: {author}\n"
            f"Motivo: {decision.justification}"
        )
        # Uma conta invadida é avisada mesmo no meio de uma enxurrada de alertas
        self.notify(ip, message, urgent=decision.attack_type == "conta comprometida")

    def notify(self, subject: str, message: str, urgent: bool = False) -> None:
        """Envia aos canais configurados e registra o resultado no painel"""
        if self.config.mode == "demo":
            message = "🎬 DEMONSTRAÇÃO\n" + message
        if self.config.mode == "demo" and not self.config.demo_alerts:
            delivery = {}
        elif self._quota.take() or urgent:
            delivery = deliver(self.config, message)
        else:
            delivery = {"todos": "omitido, alertas demais em pouco tempo"}
        self.storage.add_alert(message, delivery)
        for channel, result in delivery.items():
            if result != "enviado":
                self.logger.log_activity(f"Alerta sobre {subject} não entregue ({channel}): {result}", "error")
