from types import SimpleNamespace

import pytest
import requests

from conftest import MemoryLogger
from notification import NotificationSystem
from risk import Decision

BLOCK = Decision("bloquear", 60, "ia", "força bruta", "Muitas falhas.", confidence=90)
SECRETS = ("123456:TOKEN-SECRETO", "webhook-secreto")


@pytest.fixture
def notifier(storage):
    config = SimpleNamespace(
        mode="proteger",
        demo_alerts=False,
        telegram_bot_token=SECRETS[0],
        telegram_chat_id="42",
        discord_webhook=f"https://discord.com/api/webhooks/1/{SECRETS[1]}",
    )
    return NotificationSystem(config, storage, MemoryLogger())


@pytest.fixture
def sent(monkeypatch):
    """Troca a internet por uma lista do que seria enviado"""
    messages = []

    def post(url, json, timeout):
        messages.append((url, json))
        if isinstance(sent.status, Exception):
            raise sent.status
        return SimpleNamespace(ok=sent.status < 400, status_code=sent.status)

    sent.status = 200
    monkeypatch.setattr(requests, "post", post)
    return messages


def test_envia_aos_dois_canais_e_registra(notifier, sent, storage):
    notifier.notify_threat("45.33.32.156", BLOCK, "bloqueado por 1h")
    (telegram, telegram_body), (discord, discord_body) = sent
    assert telegram.startswith("https://api.telegram.org/bot") and telegram_body["chat_id"] == "42"
    assert "bloqueado por 1h" in telegram_body["text"] and "IA, com 90%" in discord_body["content"]
    assert discord_body["allowed_mentions"] == {"parse": []}, "um alerta não pode notificar o servidor inteiro"
    assert storage.recent_alerts()[0]["delivery"] == {"Telegram": "enviado", "Discord": "enviado"}


@pytest.mark.parametrize(
    "status, reason",
    [
        (401, "credencial recusada"),
        (429, "mensagens demais"),
        (502, "erro HTTP 502"),
        (
            requests.ConnectionError(f"falha em https://api.telegram.org/bot{SECRETS[0]}/ e {SECRETS[1]}"),
            "sem resposta",
        ),
    ],
)
def test_falha_no_envio_e_visivel_e_nao_expoe_a_credencial(notifier, sent, storage, status, reason):
    globals()["sent"].status = status
    notifier.notify_threat("45.33.32.156", BLOCK, "bloqueado por 1h")
    delivery = storage.recent_alerts()[0]["delivery"]
    assert reason in delivery["Telegram"] and reason in delivery["Discord"]
    assert len(notifier.logger.errors()) == 2
    assert not any(secret in str(delivery) + str(notifier.logger.lines) for secret in SECRETS)


def test_na_demonstracao_so_envia_se_pedirem(notifier, sent, storage):
    notifier.config.mode = "demo"
    notifier.notify_threat("203.0.113.5", BLOCK, "bloqueado por 1h")
    assert sent == [] and storage.recent_alerts()[0]["delivery"] == {}
    notifier.config.demo_alerts = True
    notifier.notify_threat("203.0.113.5", BLOCK, "bloqueado por 1h")
    assert len(sent) == 2 and all("DEMONSTRAÇÃO" in str(body) for _, body in sent)


def test_enxurrada_e_contida_mas_conta_invadida_sempre_avisa(notifier, sent, storage):
    for n in range(15):
        notifier.notify_threat(f"45.33.32.{n}", BLOCK, "bloqueado por 1h")
    assert len(sent) == 20  # dez alertas, em dois canais
    assert "omitido" in storage.recent_alerts()[0]["delivery"]["todos"]
    breach = Decision("bloquear", 60, "ia", "conta comprometida", "Login após 12 falhas.", confidence=90)
    notifier.notify_threat("45.33.32.99", breach, "bloqueado por 1h")
    assert len(sent) == 22


def test_configuracao_incompleta_e_apontada(notifier, sent):
    notifier.config.telegram_chat_id = ""
    notifier.config.discord_webhook = ""
    assert notifier.deliver("oi") == {"Telegram": "falta o TELEGRAM_CHAT_ID no .env"} and sent == []
