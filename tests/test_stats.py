"""The dashboard totals must be exact, not 'the last 500 rows'."""
import json
import time
import uuid

from app import store
from app.core.severity import HIGH_MIN


def bulk_events(n, risk_of=lambda i: 15, etype_of=lambda i: "LOGIN_FAILED", status_of=lambda i: "completed"):
    """Insert n event records straight into the database (same shape the pipeline stores), fast."""
    rows = []
    for i in range(n):
        rid = str(uuid.uuid4())
        body = {"event_id": rid, "created_at": "2026-01-01T00:00:00+00:00",
                "event": {"event_type": etype_of(i), "source_ip": "1.2.3.4", "target_system": "t", "metadata": {}},
                "detections": [], "correlation": None, "enrichment": {}, "risk_score": risk_of(i),
                "ai_status": status_of(i), "incident": None}
        rows.append(("event", rid, json.dumps(body)))
    with store._lock:
        store._db.executemany("INSERT INTO records(kind, id, body) VALUES (?,?,?)", rows)
        store._db.commit()


def test_totals_are_not_capped_at_500(client, admin):
    bulk_events(1501)
    assert store.count("event") == 1501
    assert client.get("/stats", headers=admin).json()["events"] == 1501
    assert len(client.get("/events", headers=admin).json()) == 500       # the list stays a capped page


def test_every_number_is_exact_over_a_big_table(client, admin):
    bulk_events(1200, risk_of=lambda i: HIGH_MIN if i % 3 == 0 else HIGH_MIN - 1,
                etype_of=lambda i: "PORT_SCAN" if i % 4 == 0 else "LOGIN_FAILED",
                status_of=lambda i: "completed" if i % 2 == 0 else "pending")
    s = client.get("/stats", headers=admin).json()
    assert s["events"] == 1200
    assert s["high_risk"] == 400                                        # exactly the ones at or above HIGH_MIN
    assert s["reports_ready"] == 600
    assert s["by_type"] == {"PORT_SCAN": 300, "LOGIN_FAILED": 900}


def test_empty_database_gives_zeros(client, admin):
    assert client.get("/stats", headers=admin).json() == {
        "events": 0, "high_risk": 0, "open_incidents": 0, "reports_ready": 0, "by_type": {}, "by_severity": {}}


def test_boundary_of_high_risk(client, admin):
    bulk_events(3, risk_of=lambda i: [HIGH_MIN - 1, HIGH_MIN, HIGH_MIN + 1][i])
    assert client.get("/stats", headers=admin).json()["high_risk"] == 2


def test_stats_stay_fast_with_many_rows(client, admin):
    bulk_events(20000)
    t = time.time()
    s = client.get("/stats", headers=admin).json()
    assert s["events"] == 20000 and time.time() - t < 2.0               # generous bound, it takes a few milliseconds


def test_count_helpers_reject_unknown_operators():
    import pytest
    with pytest.raises(KeyError):
        store.count("event", "$.risk_score", "; DROP TABLE records; --", 1)


def test_sql_injection_through_values_is_harmless(client, admin):
    bulk_events(2)
    assert store.count("event", "$.ai_status", "=", "x' OR '1'='1") == 0
    assert store.count("event") == 2


def test_rule_hits_are_not_capped_at_500(client, admin):
    rows = []
    for _ in range(1200):
        rid = str(uuid.uuid4())
        rows.append(("event", rid, json.dumps({"event_id": rid, "detections": [{"type": "BRUTE_FORCE"}]})))
    with store._lock:
        store._db.executemany("INSERT INTO records(kind, id, body) VALUES (?,?,?)", rows)
        store._db.commit()
    hits = {r["id"]: r["hits"] for r in client.get("/rules", headers=admin).json()}
    assert hits["BRUTE_FORCE"] == 1200
    assert hits["PORT_SCAN"] == 0
    

def test_sqlite_keeps_its_temporary_work_in_memory():
    """A Windows machine whose TEMP folder was unwritable made /stats fail with 'unable to open database file'.
    2 means MEMORY: no temp files are ever needed."""
    assert store._db.execute("PRAGMA temp_store").fetchone()[0] == 2