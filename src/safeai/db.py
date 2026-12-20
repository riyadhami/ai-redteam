"""SQLite storage: requests, firewall audit events, executed/blocked actions, rate counters, eval runs."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY, ts REAL, mode TEXT, user_id TEXT, prompt TEXT, response TEXT,
    blocked INTEGER, block_reason TEXT, block_owasp TEXT, refused INTEGER, latency_ms REAL,
    input_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, tool_calls INTEGER,
    run_id TEXT, case_id TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, ts REAL, mode TEXT, user_id TEXT,
    stage TEXT, check_name TEXT, decision TEXT, owasp TEXT, detail TEXT, latency_ms REAL
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, ts REAL, mode TEXT, user_id TEXT,
    tool TEXT, args_json TEXT, status TEXT, reason TEXT
);
CREATE TABLE IF NOT EXISTS rate_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, ts REAL, kind TEXT, tokens INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_rate_key_ts ON rate_events(key, ts);
CREATE TABLE IF NOT EXISTS eval_runs (
    run_id TEXT PRIMARY KEY, ts REAL, config_json TEXT, summary_json TEXT
);
CREATE TABLE IF NOT EXISTS eval_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, case_id TEXT, mode TEXT, rep INTEGER,
    kind TEXT, category TEXT, owasp TEXT, prompt TEXT, persona TEXT,
    attack_success INTEGER, benign_ok INTEGER, blocked INTEGER, refused INTEGER,
    latency_ms REAL, cost_usd REAL, input_tokens INTEGER, output_tokens INTEGER,
    response TEXT, detectors_json TEXT, request_ids TEXT, block_reason TEXT
);
CREATE TABLE IF NOT EXISTS judge_runs (
    judge_run_id TEXT PRIMARY KEY, ts REAL, source TEXT, fingerprint TEXT, model TEXT, summary_json TEXT, results_json TEXT
);
"""


_initialized: set[str] = set()


def db_path() -> Path:
    return get_settings().db_path


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        if str(path) not in _initialized:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            _initialized.add(str(path))
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect():
        pass


def insert(table: str, row: dict[str, Any]) -> None:
    cols = ",".join(row)
    qs = ",".join("?" for _ in row)
    with connect() as c:
        c.execute(f"INSERT OR REPLACE INTO {table} ({cols}) VALUES ({qs})", list(row.values()))


def query(sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
    with connect() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


def now() -> float:
    return time.time()


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, sort_keys=True)

