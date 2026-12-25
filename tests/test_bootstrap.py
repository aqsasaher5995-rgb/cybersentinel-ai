import logging

from fastapi.testclient import TestClient

from app import bootstrap, store
from app.auth import users
from app.core import config
from app.main import app


def set_env(monkeypatch, **kw):
    for k, v in kw.items():
        monkeypatch.setattr(config, k, v)


def test_admin_and_demo_analyst_are_created_from_settings(client, monkeypatch):
    set_env(monkeypatch, ADMIN_USERNAME="Owner", ADMIN_PASSWORD="long-secret-pass-1", DEMO_MODE=True,
            DEMO_ANALYST_USERNAME="demo", DEMO_ANALYST_PASSWORD="demo-viewer-2026")
    assert bootstrap.ensure_accounts() == ["owner", "demo"]
    assert users.get_user("owner")["role"] == "admin"
    assert users.get_user("demo")["role"] == "analyst"
    r = client.post("/auth/login", json={"username": "owner", "password": "long-secret-pass-1"})
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"


def test_existing_accounts_are_never_overwritten(monkeypatch):
    users.create_user("owner", "original-password-1", "admin")
    set_env(monkeypatch, ADMIN_USERNAME="owner", ADMIN_PASSWORD="a-different-pass-99")
    assert bootstrap.ensure_accounts() == []
    from app.auth.passwords import verify_password
    assert verify_password("original-password-1", users.get_user("owner")["password_hash"])


def test_nothing_happens_when_unset(monkeypatch):
    set_env(monkeypatch, ADMIN_USERNAME="", ADMIN_PASSWORD="", DEMO_MODE=False)
    assert bootstrap.ensure_accounts() == [] and users.list_users() == []


def test_weak_password_is_skipped_and_never_logged(monkeypatch, caplog):
    set_env(monkeypatch, ADMIN_USERNAME="owner", ADMIN_PASSWORD="short")
    with caplog.at_level(logging.DEBUG):
        assert bootstrap.ensure_accounts() == []
    assert users.get_user("owner") is None
    assert "short" not in caplog.text.replace("Password must be", "")


def test_demo_analyst_is_only_created_in_demo_mode(monkeypatch):
    set_env(monkeypatch, DEMO_MODE=False, DEMO_ANALYST_USERNAME="demo", DEMO_ANALYST_PASSWORD="demo-viewer-2026")
    assert bootstrap.ensure_accounts() == [] and users.get_user("demo") is None


def test_startup_creates_accounts(monkeypatch):
    set_env(monkeypatch, ADMIN_USERNAME="boot", ADMIN_PASSWORD="long-secret-pass-1", DEMO_MODE=False)
    with TestClient(app):
        pass
    assert users.get_user("boot")["role"] == "admin"


def test_seed_only_runs_in_demo_mode_on_an_empty_database(monkeypatch):
    set_env(monkeypatch, DEMO_MODE=False)
    assert bootstrap.seed_demo() == 0 and store.all("event") == []
    set_env(monkeypatch, DEMO_MODE=True)
    assert bootstrap.seed_demo() == 7
    assert bootstrap.seed_demo() == 0                      # second start: data is already there
    assert len(store.all("event")) == 7


def test_seeded_data_is_complete_and_sends_no_alerts(monkeypatch):
    set_env(monkeypatch, DEMO_MODE=True, TELEGRAM_BOT_TOKEN="t", TELEGRAM_CHAT_ID="1")
    bootstrap.seed_demo()
    events = store.all("event")
    assert all(e["ai_status"] == "completed" for e in events)
    assert store.all("incident") and store.all("notification") == []
    assert {"BRUTE_FORCE", "PORT_SCAN", "PRIVILEGE_ESCALATION"} <= {d["type"] for e in events for d in e["detections"]}


def test_health_shows_demo_login_but_never_the_admin_password(client, monkeypatch):
    assert client.get("/health").json() == {"status": "ok", "ai_mode": config.AI_MODE, "demo": False}
    set_env(monkeypatch, DEMO_MODE=True, ADMIN_USERNAME="owner", ADMIN_PASSWORD="long-secret-pass-1",
            DEMO_ANALYST_USERNAME="Demo", DEMO_ANALYST_PASSWORD="demo-viewer-2026")
    body = client.get("/health").json()
    assert body["demo"] is True
    assert body["demo_login"] == {"username": "demo", "password": "demo-viewer-2026"}
    assert "long-secret-pass-1" not in client.get("/health").text


def test_analysts_can_simulate_only_in_demo_mode(client, analyst, monkeypatch):
    assert client.post("/simulate/port-scan", headers=analyst).status_code == 403
    set_env(monkeypatch, DEMO_MODE=True)
    assert client.post("/simulate/port-scan", headers=analyst).status_code == 200
    assert client.post("/simulate/port-scan").status_code == 401           # still needs a login


def test_demo_analyst_still_cannot_do_admin_things(client, analyst, monkeypatch):
    set_env(monkeypatch, DEMO_MODE=True)
    assert client.get("/auth/users", headers=analyst).status_code == 403
    assert client.post("/alerts/test", headers=analyst).status_code == 403
    r = client.post("/ingest", headers=analyst, json={"event_type": "LOGIN_FAILED", "source_ip": "1.2.3.4",
                                                      "target_system": "x", "metadata": {"attempts": 9}})
    assert r.status_code == 403
