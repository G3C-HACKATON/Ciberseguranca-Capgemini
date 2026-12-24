import requests

from quota import Quota

REQUEST_TIMEOUT = 5
ALERTS_PER_MINUTE = 10

FAILURES = {
    400: "destino não encontrado",
    401: "credencial recusada",
    403: "sem permissão para enviar",
    404: "credencial recusada",
    429: "mensagens demais em pouco tempo",
}


class NotificationSystem:
    """Avisa sobre ameaças. Nenhum alerta pede aprovação: a resposta já foi executada"""

    def __init__(self, config, storage=None, logger=None):
        self.config = config
        self.storage = storage
        self.logger = logger
        self._quota = Quota(ALERTS_PER_MINUTE, 60)

    def notify_threat(self, ip, decision, outcome):
        """Monta o alerta, envia aos canais configurados e registra o resultado no painel"""
        author = "regras de reserva"
        if decision.author == "ia":
            author = f"IA, com {decision.confidence}% de confiança"
        message = (
            f"🚨 {ip}: {decision.attack_type}\n"
            f"Ação: {outcome}\n"
            f"Decidido por: {author}\n"
            f"Motivo: {decision.justification}"
        )
        # Uma conta invadida é avisada mesmo no meio de uma enxurrada de alertas
        urgent = decision.attack_type == "conta comprometida"
        if self.config.mode == "demo":
            message = "🎬 DEMONSTRAÇÃO\n" + message
        if self.config.mode == "demo" and not self.config.demo_alerts:
            delivery = {}
        elif self._quota.take() or urgent:
            delivery = self.deliver(message)
        else:
            delivery = {"todos": "omitido, alertas demais em pouco tempo"}
        self.storage.add_alert(message, delivery)
        for channel, result in delivery.items():
            if result != "enviado":
                self.logger.log_activity(f"Alerta sobre {ip} não entregue ({channel}): {result}", "error")

    def deliver(self, message):
        """Envia aos canais configurados no .env. Devolve, para cada um, "enviado" ou o motivo da falha"""
        delivery = {}
        if self.config.telegram_bot_token:
            delivery["Telegram"] = self.send_telegram(message)
        if self.config.discord_webhook:
            delivery["Discord"] = self.send_discord(message)
        return delivery

    def send_telegram(self, message):
        if not self.config.telegram_chat_id:
            return "falta o TELEGRAM_CHAT_ID no .env"
        return self._post(
            f"https://api.telegram.org/bot{self.config.telegram_bot_token}/sendMessage",
            {"chat_id": self.config.telegram_chat_id, "text": message},
        )

    def send_discord(self, message):
        # Sem menções: um alerta não deve notificar o servidor inteiro
        return self._post(self.config.discord_webhook, {"content": message, "allowed_mentions": {"parse": []}})

    @staticmethod
    def _post(url, body):
        # O endereço contém a credencial: nenhuma mensagem de erro pode incluí-lo
        try:
            response = requests.post(url, json=body, timeout=REQUEST_TIMEOUT)
        except requests.RequestException as e:
            return f"sem resposta ({type(e).__name__})"
        if response.ok:
            return "enviado"
        return FAILURES.get(response.status_code, f"erro HTTP {response.status_code}")
