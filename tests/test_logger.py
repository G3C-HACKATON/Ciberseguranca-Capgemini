import logging

import pytest

import logger as logger_module
from logger import SecurityLogger


@pytest.fixture
def clean_logger():
    log = logging.getLogger("SecurityMonitor")
    saved, log.handlers = log.handlers, []
    yield
    for handler in log.handlers:
        handler.close()
    log.handlers = saved


def test_cada_evento_gera_uma_linha_com_o_nivel_certo(tmp_path, clean_logger, monkeypatch):
    monkeypatch.setattr(logger_module.st, "session_state", type("State", (dict,), {"__setattr__": dict.__setitem__})())
    for _ in range(5):  # como em cinco recargas da página
        log = SecurityLogger(tmp_path)
    log.log_activity("tudo certo", "success")
    log.log_activity("suspeito", "warning")
    log.log_activity("quebrou", "error")
    lines = (tmp_path / "security_monitor.log").read_text(encoding="utf-8").splitlines()
    assert [line.split(" - ", 1)[1] for line in lines] == [
        "INFO - SUCCESS: tudo certo", "WARNING - suspeito", "ERROR - quebrou"]
