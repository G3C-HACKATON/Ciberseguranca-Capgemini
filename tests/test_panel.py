from pathlib import Path
from types import SimpleNamespace

import pytest
from streamlit.testing.v1 import AppTest

import front

MAIN = str(Path(__file__).resolve().parent.parent / "main.py")


@pytest.fixture
def panel(monkeypatch, tmp_path):
    clock = [1e9]
    monkeypatch.setattr(front, "time", SimpleNamespace(
        time=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s)))
    monkeypatch.setattr(front.st, "rerun", lambda *a, **k: None)
    monkeypatch.setattr("logger.SecurityLogger._setup_logging", lambda self: __import__("logging").getLogger("teste"))
    return AppTest.from_file(MAIN, default_timeout=30)


def test_abre_e_simula_sem_executar_nenhum_comando(panel, commands):
    for _ in range(20):
        panel.run()
    assert not panel.exception and not panel.error
    assert "simulados" in panel.info[0].value
    assert panel.session_state.blocked_ips
    assert commands == []
