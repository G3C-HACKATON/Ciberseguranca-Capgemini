class NotificationSystem:
    """Avisa sobre ameaças. Nenhum alerta pede aprovação: a resposta já foi executada"""

    def __init__(self, config, storage, logger):
        self.config = config
        self.storage = storage
        self.logger = logger

    def notify_threat(self, ip, decision, outcome):
        """Monta o alerta e o publica no painel"""
        author = "IA" if decision.author == "ia" else "Regras"
        message = (f"🚨 {ip}: {decision.attack_type}\n"
                   f"Ação: {outcome}\n"
                   f"Decidido por: {author}\n"
                   f"Motivo: {decision.justification}")
        if self.config.mode == "demo":
            message = "🎬 DEMONSTRAÇÃO\n" + message
        self.storage.add_alert(message, {"painel": "exibido"})
