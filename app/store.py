"""Tiny SQLite store so events, incidents and AI reports survive a restart."""
import json
import sqlite3
import threading
from app.core.config import DB_PATH

_lock = threading.Lock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db.execute("PRAGMA temp_store = MEMORY")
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


# The stats below use SQLite's built-in JSON functions (SQLite 3.38 or newer, which every current Python ships with).
try:
    _db.execute("SELECT json_extract('{\"a\": 1}', '$.a')").fetchone()
except sqlite3.Error as exc:                                  # pragma: no cover - only on very old SQLite builds
    raise RuntimeError("This SQLite build has no JSON support. Use Python 3.10+ or SQLite 3.38+.") from exc

_OPS = {"=": "=", "!=": "!=", ">=": ">=", "<=": "<=", ">": ">", "<": "<"}


def count(kind: str, path: str = None, op: str = "=", value=None) -> int:
    """How many records of a kind exist, optionally only those whose JSON field at `path` matches (e.g. '$.risk_score' >= 65).
    Counted inside the database, so it is exact however many rows there are."""
    sql, params = "SELECT COUNT(*) FROM records WHERE kind=?", [kind]
    if path is not None:
        sql += f" AND json_extract(body, ?) {_OPS[op]} ?"
        params += [path, value]
    with _lock:
        return _db.execute(sql, params).fetchone()[0]


def group_count(kind: str, path: str) -> dict:
    """{value: how many records have it} for a JSON field, e.g. events per event_type."""
    with _lock:
        rows = _db.execute(
            "SELECT json_extract(body, ?), COUNT(*) FROM records WHERE kind=? GROUP BY 1", (path, kind)
        ).fetchall()
    return {k: n for k, n in rows if k is not None}


def detection_counts() -> dict:
    """{rule id: how many times it fired} over ALL events, counted inside the database."""
    with _lock:
        rows = _db.execute(
            "SELECT json_extract(d.value, '$.type'), COUNT(*) "
            "FROM records, json_each(records.body, '$.detections') AS d WHERE records.kind='event' GROUP BY 1"
        ).fetchall()
    return dict(rows)


def unfinished_reports() -> list:
    """Ids of events whose AI report never finished (for example the server stopped half way)."""
    with _lock:
        rows = _db.execute(
            "SELECT id FROM records WHERE kind='event' "
            "AND json_extract(body, '$.ai_status') IN ('pending', 'processing') ORDER BY seq"
        ).fetchall()
    return [r[0] for r in rows]


def purge_older_than(cutoff: str) -> int:
    """Delete monitoring data from before `cutoff` (ISO time). Incidents that are not closed, and the event
    each one links to, are kept. Users, settings and the audit log are never touched."""
    with _lock:
        total = 0
        for sql in (
            "DELETE FROM records WHERE kind='incident' AND json_extract(body, '$.status')='CLOSED' "
            "AND julianday(json_extract(body, '$.closed_at')) < julianday(?)",
            "DELETE FROM records WHERE kind='event' AND julianday(json_extract(body, '$.created_at')) < julianday(?) "
            "AND id NOT IN (SELECT json_extract(body, '$.event_id') FROM records WHERE kind='incident' "
            "AND json_extract(body, '$.status')!='CLOSED')",
            "DELETE FROM records WHERE kind='notification' AND julianday(json_extract(body, '$.sent_at')) < julianday(?)",
        ):
            total += _db.execute(sql, (cutoff,)).rowcount
        total += _db.execute(
            "DELETE FROM records WHERE kind='report' AND id NOT IN (SELECT id FROM records WHERE kind='event')"
        ).rowcount
        _db.commit()
    return total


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