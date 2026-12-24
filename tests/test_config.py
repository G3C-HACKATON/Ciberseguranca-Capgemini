import pytest

from config import Config, ConfigError


def test_padrao_e_a_demonstracao():
    config = Config()
    assert config.mode == "demo" and config.database.name == "demo.db"


@pytest.mark.parametrize("name, value, message", [
    ("MODO", "turbo", "MODO"), ("IPS_PROTEGIDOS", "45.33.32.156, roteador", "'roteador'"),
    ("BLOQUEAR_REDE_LOCAL", "talvez", "'sim' ou 'nao'"),
])
def test_valor_errado_e_explicado(monkeypatch, name, value, message):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=message):
        Config()


def test_le_a_lista_de_protegidos(monkeypatch):
    monkeypatch.setenv("IPS_PROTEGIDOS", "45.33.32.156, 104.16.0.0/16")
    assert Config().protected_ips == ["45.33.32.156", "104.16.0.0/16"]
