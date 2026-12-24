import logging

import pytest

from logger import SecurityLogger, read_recent_logs


@pytest.fixture(autouse=True)
def clean_logger():
    log = logging.getLogger("SecurityMonitor")
    saved, log.handlers = log.handlers, []
    yield
    for handler in log.handlers:
        handler.close()
    log.handlers = saved


def test_cada_evento_gera_uma_linha_com_o_nivel_certo(tmp_path):
    log_file = tmp_path / "logs" / "agente.log"
    for _ in range(5):
        log = SecurityLogger(log_file)
    log.log_activity("tudo certo", "success")
    log.log_activity("suspeito", "warning")
    log.log_activity("quebrou", "error")
    assert [line.split(" - ", 1)[1] for line in read_recent_logs(log_file)] == [
        "INFO - SUCCESS: tudo certo",
        "WARNING - suspeito",
        "ERROR - quebrou",
    ]


def test_le_so_o_final_do_arquivo(tmp_path):
    log_file = tmp_path / "grande.log"
    log_file.write_text("".join(f"linha {n}\n" for n in range(50_000)), encoding="utf-8")
    assert read_recent_logs(log_file, 2) == ["linha 49998", "linha 49999"]
    assert read_recent_logs(tmp_path / "nao-existe.log") == []
