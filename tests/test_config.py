import pytest

from config import MODES, Config, ConfigError


def test_padrao_e_a_demonstracao():
    config = Config()
    assert config.mode == "demo" and config.database.name == "demo.db"


@pytest.mark.parametrize(
    "name, value, message",
    [
        ("MODO", "turbo", "MODO"),
        ("IPS_PROTEGIDOS", "45.33.32.156, roteador", "'roteador'"),
        ("BLOQUEAR_REDE_LOCAL", "talvez", "'sim' ou 'nao'"),
        ("PORTA_ISCA", "70000", "PORTA_ISCA"),
        ("PORTA_ISCA", "ssh", "PORTA_ISCA"),
    ],
)
def test_valor_errado_e_explicado(monkeypatch, name, value, message):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=message):
        Config()


def test_fora_do_linux_so_existe_a_demonstracao(monkeypatch):
    monkeypatch.setattr("platform.system", lambda: "Windows")
    assert Config().mode == "demo"
    monkeypatch.setenv("MODO", "observar")
    with pytest.raises(ConfigError, match="só funciona no Linux"):
        Config()


def test_cada_modo_tem_o_proprio_banco_e_o_proprio_log(monkeypatch):
    monkeypatch.setattr("platform.system", lambda: "Linux")
    assert len({Config(mode).database for mode in MODES}) == len(MODES)
    assert len({Config(mode).log_file for mode in MODES}) == len(MODES)


def test_le_a_lista_de_protegidos(monkeypatch):
    monkeypatch.setenv("IPS_PROTEGIDOS", "45.33.32.156, 104.16.0.0/16")
    assert Config().protected_ips == ["45.33.32.156", "104.16.0.0/16"]


def test_le_os_logs_do_site(monkeypatch):
    assert Config().site_logs == []
    monkeypatch.setenv("LOG_DO_SITE", "/srv/loja/access.log, /srv/blog/access.log")
    assert Config().site_logs == ["/srv/loja/access.log", "/srv/blog/access.log"]
