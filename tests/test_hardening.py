"""Break-in detection, parallel events, login limits and interrupted reports."""
from concurrent.futures import ThreadPoolExecutor

from agent.aggregator import Aggregator
from agent.ssh_parser import parse_line
from app import bootstrap, store
from app.auth import users
from app.core import config
from app.pipeline.event_pipeline import process_event


def _event(kind, ip="8.8.4.4", **meta):
    return {"event_type": kind, "source_ip": ip, "target_system": "ssh", "metadata": meta}


def test_success_after_brute_force_is_critical():
    process_event(_event("LOGIN_FAILED", attempts=20))
    r = process_event(_event("LOGIN_SUCCESS", user="root"))
    assert r["detections"][0]["type"] == "BRUTE_FORCE_SUCCESS"
    assert r["incident"]["severity"] == "CRITICAL"


def test_success_after_a_few_typos_or_from_another_ip_is_not_flagged():
    process_event(_event("LOGIN_FAILED", attempts=3))
    assert not process_event(_event("LOGIN_SUCCESS"))["detections"]
    process_event(_event("LOGIN_FAILED", attempts=20))
    assert not process_event(_event("LOGIN_SUCCESS", ip="1.1.1.1"))["detections"]


def test_agent_sends_failures_before_the_success_that_followed():
    agg = Aggregator()
    lines = [f"Dec 10 10:00:0{i} host sshd[1]: Failed password for root from 8.8.4.4 port 22 ssh2" for i in range(6)]
    lines.append("Dec 10 10:00:07 host sshd[1]: Accepted password for root from 8.8.4.4 port 22 ssh2")
    for line in lines:
        agg.add(parse_line(line))
    assert [e["event_type"] for e in agg.flush()] == ["LOGIN_FAILED", "LOGIN_SUCCESS"]


def test_parallel_events_make_one_incident_and_none_are_lost():
    with ThreadPoolExecutor(30) as pool:
        list(pool.map(lambda _: process_event(_event("LOGIN_FAILED", attempts=10)), range(60)))
    incidents = store.all("incident")
    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 60 and len(incidents[0]["alerts"]) == 60


def test_password_spraying_is_limited_per_address(client):
    codes = [client.post("/auth/login", json={"username": f"user{i}", "password": "x"}).status_code for i in range(25)]
    assert codes[:20] == [401] * 20 and set(codes[20:]) == {429}


def test_shared_demo_password_cannot_be_changed(client, login, monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    monkeypatch.setattr(config, "DEMO_ANALYST_USERNAME", "demo")
    users.create_user("demo", "correct-horse-1", "analyst")
    r = client.post("/auth/password", headers=login("demo"),
                    json={"old_password": "correct-horse-1", "new_password": "hijacked-pass-1"})
    assert r.status_code == 403
    login("demo")


def test_interrupted_reports_are_finished_on_restart():
    done = process_event(_event("PORT_SCAN", ports_scanned=50))["event_id"]
    rec = store.get("event", done)
    rec["ai_status"] = "processing"
    store.save("event", done, rec)
    waiting = process_event(_event("PORT_SCAN", ports_scanned=50))["event_id"]
    assert store.unfinished_reports() == [done, waiting]
    bootstrap.resume_reports(store.unfinished_reports())
    assert store.unfinished_reports() == []
    assert store.get("report", done)["status"] == "completed"


def test_password_change_ends_old_sessions(client, login):
    users.create_user("anna", "correct-horse-1", "analyst")
    old = login("anna")
    r = client.post("/auth/password", headers=old,
                    json={"old_password": "correct-horse-1", "new_password": "brand-new-pass-1"})
    assert client.get("/auth/me", headers=old).status_code == 401
    new = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/auth/me", headers=new).status_code == 200


def test_audit_log_records_actions_without_secrets_and_survives_reset(client, admin, analyst):
    client.post("/auth/login", json={"username": "ghost", "password": "secret-guess-123"})
    client.post("/auth/users", headers=admin, json={"username": "carl", "password": "carls-password-1"})
    client.delete("/auth/users/carl", headers=admin)
    client.delete("/reset", headers=admin)
    r = client.get("/auth/audit", headers=admin)
    actions = [e["action"] for e in r.json()]
    assert actions[:4] == ["data_reset", "user_deleted", "user_created", "login_failed"]
    assert "secret-guess-123" not in r.text and "carls-password-1" not in r.text
    assert client.get("/auth/audit", headers=analyst).status_code == 403
    assert client.get("/auth/audit").status_code == 401


def test_retention_removes_only_old_finished_data(monkeypatch):
    old = "2020-01-01T00:00:00+00:00"

    def aged_event(ip):
        rec = process_event(_event("LOGIN_FAILED", ip=ip, attempts=10))
        rec["created_at"] = old
        store.save("event", rec["event_id"], rec)
        store.save("report", rec["event_id"], {"status": "completed"})
        return rec

    closed, still_open = aged_event("8.8.4.4"), aged_event("1.1.1.1")
    inc = store.get("incident", closed["incident"]["incident_id"])
    store.save("incident", inc["incident_id"], {**inc, "status": "CLOSED", "closed_at": old})
    recent = process_event(_event("PORT_SCAN", ip="9.9.9.9", ports_scanned=50))
    users.create_user("boss", "correct-horse-1", "admin")

    assert bootstrap.purge_old_data() == 0          # off by default
    monkeypatch.setattr(config, "RETENTION_DAYS", 90)
    assert bootstrap.purge_old_data() == 3          # closed incident, its event, its report
    assert store.get("event", closed["event_id"]) is None and store.get("report", closed["event_id"]) is None
    assert store.get("event", still_open["event_id"]) and store.get("report", still_open["event_id"])
    assert store.get("incident", still_open["incident"]["incident_id"])
    assert store.get("event", recent["event_id"]) and users.get_user("boss")
    assert store.all("audit")[0]["action"] == "retention_purge"
