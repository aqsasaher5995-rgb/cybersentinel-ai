import os
import tempfile

# Must be set before the app is imported: the database path and secrets are read at import time.
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["JWT_SECRET"] = "test-secret-not-for-real-use"
os.environ["INGEST_KEY"] = "agent-key-123"
os.environ.pop("ABUSEIPDB_KEY", None)
os.environ.pop("ALERT_MIN_RISK", None)      # tests rely on the built-in default

import pytest
from fastapi.testclient import TestClient

from app import store
from app.alerts import notifier
from app.auth import users
from app.main import app
from app.pipeline.event_pipeline import corr_engine
from app.routes import auth as auth_routes


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """Every test starts with an empty database and no leftover in-memory state."""
    with store._lock:
        store._db.execute("DELETE FROM records")
        store._db.commit()
    corr_engine.event_store.clear()
    auth_routes._fails.clear()
    auth_routes._ip_fails.clear()
    notifier._last_sent.clear()
    monkeypatch.setattr("app.ai.analysis_store.time.sleep", lambda s: None)   # skip the 2s "typing" pause


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def login(client):
    def _login(username, password="correct-horse-1"):
        r = client.post("/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return _login


@pytest.fixture
def admin(login):
    users.create_user("boss", "correct-horse-1", "admin")
    return login("boss")


@pytest.fixture
def analyst(login):
    users.create_user("anna", "correct-horse-1", "analyst")
    return login("anna")
