"""Estado do agente em SQLite. O agente escreve; o painel lê e deixa pedidos"""

import json
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, source TEXT NOT NULL, ip TEXT NOT NULL,
    kind TEXT NOT NULL, details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_by_ip ON events (ip, time);
CREATE INDEX IF NOT EXISTS events_by_time ON events (time);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL,
    minutes INTEGER NOT NULL, author TEXT NOT NULL, confidence INTEGER, attack_type TEXT NOT NULL,
    justification TEXT NOT NULL, adjustment TEXT NOT NULL, outcome TEXT NOT NULL, seconds REAL,
    score INTEGER NOT NULL, reasons TEXT NOT NULL, facts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_by_ip ON decisions (ip);
CREATE INDEX IF NOT EXISTS decisions_by_time ON decisions (time);

CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY, ip TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
    status TEXT NOT NULL, author TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS blocks_by_ip ON blocks (ip, created);

CREATE TABLE IF NOT EXISTS watchlist (
    ip TEXT PRIMARY KEY, since REAL NOT NULL, until REAL NOT NULL, reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reputation (ip TEXT PRIMARY KEY, time REAL NOT NULL, data TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, action TEXT NOT NULL, ip TEXT NOT NULL,
    status TEXT NOT NULL, reply TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, message TEXT NOT NULL, delivery TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

JSON_COLUMNS = ("details", "reasons", "facts", "delivery", "data")
REPUTATION_LIFETIME = 24 * 60 * 60


class Storage:
    """Acesso ao banco, seguro para várias threads e para dois processos (agente e painel)"""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._clock = clock
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _execute(self, sql: str, *args: object) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def _rows(self, sql: str, *args: object) -> list[dict[str, Any]]:
        with self._lock:
            rows = [dict(row) for row in self._db.execute(sql, args)]
        for row in rows:
            for column in JSON_COLUMNS:
                if column in row:
                    row[column] = json.loads(row[column])
        return rows

    def _insert(self, table: str, **values: object) -> int | None:
        values = {k: json.dumps(v, ensure_ascii=False) if k in JSON_COLUMNS else v for k, v in values.items()}
        columns = ", ".join(values)
        marks = ", ".join("?" * len(values))
        return self._execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", *values.values()).lastrowid

    # Eventos

    def add_event(self, event: dict[str, Any]) -> None:
        self._insert("events", **event)

    def events_for(self, ip: str, since: float) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM events WHERE ip = ? AND time > ? ORDER BY time, id", ip, since)

    def events_since(self, since: float) -> list[dict[str, Any]]:
        return self._rows("SELECT time, kind FROM events WHERE time >= ? ORDER BY time", since)

    def latest_event(self, kind: str, since: float) -> dict[str, Any] | None:
        found = self._rows("SELECT * FROM events WHERE time >= ? AND kind = ? ORDER BY time DESC LIMIT 1", since, kind)
        return found[0] if found else None

    # Decisões

    def add_decision(self, **values: object) -> None:
        self._insert("decisions", time=self._clock(), **values)

    def recent_decisions(self, limit: int = 50, ip: str | None = None) -> list[dict[str, Any]]:
        if ip:
            return self._rows("SELECT * FROM decisions WHERE ip = ? ORDER BY id DESC LIMIT ?", ip, limit)
        return self._rows("SELECT * FROM decisions ORDER BY id DESC LIMIT ?", limit)

    def latest_by_ip(self, limit: int = 5) -> list[dict[str, Any]]:
        """A decisão mais recente de cada um dos últimos IPs avaliados"""
        return self._rows(
            "SELECT * FROM decisions WHERE id IN (SELECT MAX(id) FROM decisions GROUP BY ip "
            "ORDER BY MAX(id) DESC LIMIT ?) ORDER BY id DESC",
            limit,
        )

    def count_decisions(self, since: float) -> list[dict[str, Any]]:
        """Conta as decisões por ação e autor"""
        return self._rows(
            "SELECT action, author, COUNT(*) AS total FROM decisions WHERE time >= ? GROUP BY action, author", since
        )

    # Bloqueios

    def add_block(self, ip: str, seconds: float, status: str, author: str, reason: str) -> None:
        """Registra um bloqueio. Um novo prazo substitui o bloqueio ativo do mesmo IP"""
        now = self._clock()
        with self._lock:
            if status == "ativo":
                self.end_block(ip, "substituido")
            self._insert(
                "blocks", ip=ip, created=now, expires=now + seconds, status=status, author=author, reason=reason
            )

    def active_blocks(self) -> list[dict[str, Any]]:
        return self._rows(
            "SELECT * FROM blocks WHERE status = 'ativo' AND expires > ? ORDER BY created DESC", self._clock()
        )

    def active_block(self, ip: str) -> dict[str, Any] | None:
        return next(
            iter(
                self._rows("SELECT * FROM blocks WHERE ip = ? AND status = 'ativo' AND expires > ?", ip, self._clock())
            ),
            None,
        )

    def end_block(self, ip: str, status: str) -> None:
        self._execute(
            "UPDATE blocks SET status = ?, expires = MIN(expires, ?) WHERE ip = ? AND status = 'ativo'",
            status,
            self._clock(),
            ip,
        )

    def last_unblock(self, ip: str) -> float:
        """Quando alguém desbloqueou o IP pela última vez, ou 0 se nunca aconteceu"""
        rows = self._rows("SELECT MAX(expires) AS last FROM blocks WHERE ip = ? AND status = 'removido'", ip)
        return rows[0]["last"] or 0

    def expire_blocks(self) -> list[str]:
        """Encerra os bloqueios vencidos e devolve os IPs liberados"""
        now = self._clock()
        with self._lock:
            expired = self._rows("SELECT ip FROM blocks WHERE status = 'ativo' AND expires <= ?", now)
            if expired:
                self._execute("UPDATE blocks SET status = 'expirado' WHERE status = 'ativo' AND expires <= ?", now)
        return [block["ip"] for block in expired]

    def count_blocks(self, ip: str, since: float) -> int:
        """Quantas vezes o IP já foi bloqueado. Prazos substituídos contam como um só bloqueio"""
        return self._rows(
            "SELECT COUNT(*) AS total FROM blocks WHERE ip = ? AND created >= ? AND status IN ('ativo', 'expirado')",
            ip,
            since,
        )[0]["total"]

    # Monitoramento

    def watch(self, ip: str, seconds: float, reason: str) -> None:
        """Coloca o IP em observação ou renova o prazo, mantendo a data de início"""
        now = self._clock()
        self._execute("DELETE FROM watchlist WHERE ip = ? AND until <= ?", ip, now)
        self._execute(
            "INSERT INTO watchlist (ip, since, until, reason) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (ip) DO UPDATE SET until = excluded.until, reason = excluded.reason",
            ip,
            now,
            now + seconds,
            reason,
        )

    def watched(self, ip: str) -> dict[str, Any] | None:
        return next(iter(self._rows("SELECT * FROM watchlist WHERE ip = ? AND until > ?", ip, self._clock())), None)

    def watchlist(self) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM watchlist WHERE until > ? ORDER BY since DESC", self._clock())

    # Reputação

    def save_reputation(self, ip: str, data: dict[str, int]) -> None:
        self._execute("DELETE FROM reputation WHERE ip = ?", ip)
        self._insert("reputation", ip=ip, time=self._clock(), data=data)

    def reputation(self, ip: str) -> dict[str, int] | None:
        """O que as fontes externas disseram sobre o IP nas últimas 24h, ou None"""
        rows = self._rows(
            "SELECT data FROM reputation WHERE ip = ? AND time > ?", ip, self._clock() - REPUTATION_LIFETIME
        )
        return rows[0]["data"] if rows else None

    # Pedidos feitos pelo painel

    def add_request(self, action: str, ip: str) -> int | None:
        return self._insert("requests", time=self._clock(), action=action, ip=ip, status="pendente", reply="")

    def pending_requests(self) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM requests WHERE status = 'pendente' ORDER BY id")

    def finish_request(self, request_id: int, status: str, reply: str) -> None:
        self._execute("UPDATE requests SET status = ?, reply = ? WHERE id = ?", status, reply, request_id)

    def request(self, request_id: int) -> dict[str, Any] | None:
        return next(iter(self._rows("SELECT * FROM requests WHERE id = ?", request_id)), None)

    # Alertas

    def add_alert(self, message: str, delivery: dict[str, str]) -> None:
        self._insert("alerts", time=self._clock(), message=message, delivery=delivery)

    def recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", limit)

    # Estado geral

    def set_state(self, key: str, value: dict[str, Any] | None) -> None:
        self._execute(
            "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            key,
            json.dumps(value),
        )

    def get_state(self, key: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT value FROM state WHERE key = ?", key)
        return json.loads(rows[0]["value"]) if rows else None

    def purge(self, before: float) -> None:
        """Apaga o histórico antigo para o banco não crescer sem limite"""
        for table, column in (
            ("events", "time"),
            ("decisions", "time"),
            ("alerts", "time"),
            ("requests", "time"),
            ("reputation", "time"),
            ("blocks", "expires"),
            ("watchlist", "until"),
        ):
            self._execute(f"DELETE FROM {table} WHERE {column} < ?", before)
