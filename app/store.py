"""Tiny SQLite store so events, incidents and AI reports survive a restart."""
import json
import sqlite3
import threading
from app.core.config import DB_PATH

_lock = threading.Lock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db.execute(
    "CREATE TABLE IF NOT EXISTS records (kind TEXT, id TEXT, seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)"
)
_db.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux ON records(kind, id)")


def save(kind: str, rid: str, body: dict):
    with _lock:
        _db.execute(
            "INSERT INTO records(kind, id, body) VALUES (?,?,?) "
            "ON CONFLICT(kind, id) DO UPDATE SET body=excluded.body",
            (kind, rid, json.dumps(body, default=str)),
        )
        _db.commit()


def get(kind: str, rid: str):
    with _lock:
        row = _db.execute("SELECT body FROM records WHERE kind=? AND id=?", (kind, rid)).fetchone()
    return json.loads(row[0]) if row else None


def all(kind: str, limit: int = 500):
    with _lock:
        rows = _db.execute(
            "SELECT body FROM records WHERE kind=? ORDER BY seq DESC LIMIT ?", (kind, limit)
        ).fetchall()
    return [json.loads(r[0]) for r in rows]


MONITORING_KINDS = ("event", "incident", "report")


def clear(kinds=MONITORING_KINDS):
    """Delete monitoring data only. Users and settings are never touched unless asked for by name."""
    with _lock:
        _db.execute(f"DELETE FROM records WHERE kind IN ({','.join('?' * len(kinds))})", tuple(kinds))
        _db.commit()
