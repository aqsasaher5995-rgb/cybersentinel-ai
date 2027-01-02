"""Login, roles, tokens and the protection of every endpoint."""
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.auth import tokens, users
from app.auth.passwords import hash_password, verify_password
from app.core import config

PROTECTED_GET = ["/events", "/incidents", "/rules", "/reports", "/stats", "/scenarios", "/auth/me", "/auth/users"]


# ---- passwords
def test_hash_is_salted_and_verifies():
    a, b = hash_password("secret-password"), hash_password("secret-password")
    assert a != b and "secret-password" not in a
    assert verify_password("secret-password", a) and not verify_password("wrong", a)


def test_malformed_hash_is_just_false():
    for bad in ("", "plaintext", "scrypt$x$y", "a$b$c$d$e$f"):
        assert verify_password("x", bad) is False


# ---- login
def test_login_success(client):
    users.create_user("boss", "correct-horse-1", "admin")
    r = client.post("/auth/login", json={"username": "BOSS ", "password": "correct-horse-1"})   # case/space tolerant
    assert r.status_code == 200 and r.json()["user"] == {"username": "boss", "role": "admin", "created_at": r.json()["user"]["created_at"]}
    assert "password" not in r.text


def test_wrong_password_and_unknown_user_look_identical(client):
    users.create_user("boss", "correct-horse-1", "admin")
    a = client.post("/auth/login", json={"username": "boss", "password": "nope-nope-nope"})
    b = client.post("/auth/login", json={"username": "ghost", "password": "nope-nope-nope"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_lockout_after_five_failures(client):
    users.create_user("boss", "correct-horse-1", "admin")
    for _ in range(5):
        assert client.post("/auth/login", json={"username": "boss", "password": "bad-bad-bad"}).status_code == 401
    assert client.post("/auth/login", json={"username": "boss", "password": "bad-bad-bad"}).status_code == 429
    assert client.post("/auth/login", json={"username": "boss", "password": "correct-horse-1"}).status_code == 429
    users.create_user("other", "correct-horse-1", "analyst")                       # a different user is unaffected
    assert client.post("/auth/login", json={"username": "other", "password": "correct-horse-1"}).status_code == 200


def test_success_resets_failure_count(client):
    users.create_user("boss", "correct-horse-1", "admin")
    for _ in range(4):
        client.post("/auth/login", json={"username": "boss", "password": "bad-bad-bad"})
    assert client.post("/auth/login", json={"username": "boss", "password": "correct-horse-1"}).status_code == 200
    for _ in range(4):
        assert client.post("/auth/login", json={"username": "boss", "password": "bad-bad-bad"}).status_code == 401


# ---- tokens
def test_bad_tokens_are_rejected(client):
    users.create_user("boss", "correct-horse-1", "admin")
    now = datetime.now(timezone.utc)
    secret = tokens._get_secret()
    cases = {
        "garbage": "not.a.token",
        "expired": jwt.encode({"sub": "boss", "exp": now - timedelta(minutes=1)}, secret, algorithm="HS256"),
        "wrong secret": jwt.encode({"sub": "boss", "exp": now + timedelta(hours=1)}, "another-secret-another-secret-123", algorithm="HS256"),
        "no expiry": jwt.encode({"sub": "boss"}, secret, algorithm="HS256"),
        "alg none": jwt.encode({"sub": "boss", "exp": now + timedelta(hours=1)}, None, algorithm="none"),
    }
    for name, tok in cases.items():
        r = client.get("/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 401, name


def test_token_for_deleted_user_stops_working(client, admin):
    users.create_user("temp", "correct-horse-1", "analyst")
    tok = client.post("/auth/login", json={"username": "temp", "password": "correct-horse-1"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/auth/me", headers=h).status_code == 200
    assert client.delete("/auth/users/temp", headers=admin).status_code == 200
    assert client.get("/auth/me", headers=h).status_code == 401


def test_generated_secret_is_stable_and_stored(monkeypatch):
    monkeypatch.setattr(config, "JWT_SECRET", "")
    monkeypatch.setattr(tokens, "_secret", None)
    first = tokens._get_secret()
    monkeypatch.setattr(tokens, "_secret", None)                 # simulate a restart
    assert tokens._get_secret() == first and len(first) >= 40


# ---- protection
@pytest.mark.parametrize("path", PROTECTED_GET)
def test_anonymous_is_refused(client, path):
    assert client.get(path).status_code == 401


def test_health_is_public(client):
    assert client.get("/health").status_code == 200


def test_anonymous_cannot_write(client):
    body = {"event_type": "LOGIN_FAILED", "source_ip": "1.2.3.4"}
    assert client.post("/ingest", json=body).status_code == 401
    assert client.post("/simulate/brute-force").status_code == 401
    assert client.delete("/reset").status_code == 401


def test_analyst_can_read_but_not_write(client, analyst):
    for path in ("/events", "/incidents", "/stats", "/rules", "/reports"):
        assert client.get(path, headers=analyst).status_code == 200
    body = {"event_type": "LOGIN_FAILED", "source_ip": "1.2.3.4"}
    assert client.post("/ingest", json=body, headers=analyst).status_code == 403
    assert client.post("/simulate/brute-force", headers=analyst).status_code == 403
    assert client.delete("/reset", headers=analyst).status_code == 403
    assert client.get("/auth/users", headers=analyst).status_code == 403
    assert client.post("/auth/users", json={"username": "evil", "password": "long-enough-pw", "role": "admin"},
                       headers=analyst).status_code == 403


def test_admin_can_do_everything(client, admin):
    assert client.post("/simulate/brute-force", headers=admin).status_code == 200
    assert client.get("/events", headers=admin).status_code == 200
    assert client.delete("/reset", headers=admin).status_code == 200


# ---- agent key
def test_agent_key_can_ingest_only(client):
    body = {"event_type": "LOGIN_FAILED", "source_ip": "1.2.3.4", "metadata": {"attempts": 6}}
    assert client.post("/ingest", json=body, headers={"X-Ingest-Key": "agent-key-123"}).status_code == 200
    assert client.post("/ingest", json=body, headers={"X-Ingest-Key": "wrong"}).status_code == 401
    assert client.get("/events", headers={"X-Ingest-Key": "agent-key-123"}).status_code == 401   # key cannot read
    assert client.delete("/reset", headers={"X-Ingest-Key": "agent-key-123"}).status_code == 401


def test_ingest_key_disabled_when_not_configured(client, monkeypatch):
    monkeypatch.setattr(config, "INGEST_KEY", "")
    body = {"event_type": "LOGIN_FAILED", "source_ip": "1.2.3.4"}
    assert client.post("/ingest", json=body, headers={"X-Ingest-Key": ""}).status_code == 401
    assert client.post("/ingest", json=body, headers={"X-Ingest-Key": "agent-key-123"}).status_code == 401


# ---- user management
def test_admin_creates_user_who_can_log_in(client, admin):
    r = client.post("/auth/users", json={"username": "Sam", "password": "long-enough-pw", "role": "analyst"}, headers=admin)
    assert r.status_code == 201 and r.json()["username"] == "sam" and "password" not in r.text
    assert client.post("/auth/login", json={"username": "sam", "password": "long-enough-pw"}).status_code == 200


@pytest.mark.parametrize("body,code", [
    ({"username": "boss", "password": "long-enough-pw", "role": "analyst"}, 409),    # taken
    ({"username": "sam", "password": "short", "role": "analyst"}, 422),             # weak password
    ({"username": "a b", "password": "long-enough-pw", "role": "analyst"}, 422),    # bad username
    ({"username": "sam", "password": "long-enough-pw", "role": "root"}, 422),       # bad role
])
def test_create_user_rules(client, admin, body, code):
    assert client.post("/auth/users", json=body, headers=admin).status_code == code


def test_list_users_never_shows_hashes(client, admin, analyst):
    r = client.get("/auth/users", headers=admin)
    assert {u["username"] for u in r.json()} == {"boss", "anna"} and "hash" not in r.text and "scrypt" not in r.text


def test_cannot_delete_self_or_last_admin(client, admin):
    assert client.delete("/auth/users/boss", headers=admin).status_code == 400
    users.create_user("boss2", "correct-horse-1", "admin")
    other = {"Authorization": "Bearer " + tokens.create_token("boss2", users.get_user("boss2")["password_hash"])}
    assert client.delete("/auth/users/boss", headers=other).status_code == 200       # fine: boss2 remains admin
    assert client.delete("/auth/users/ghost", headers=other).status_code == 404


def test_change_password(client, analyst):
    assert client.post("/auth/password", json={"old_password": "wrong-wrong-1", "new_password": "brand-new-pass-1"}, headers=analyst).status_code == 401
    assert client.post("/auth/password", json={"old_password": "correct-horse-1", "new_password": "short"}, headers=analyst).status_code == 422
    assert client.post("/auth/password", json={"old_password": "correct-horse-1", "new_password": "brand-new-pass-1"}, headers=analyst).status_code == 200
    assert client.post("/auth/login", json={"username": "anna", "password": "correct-horse-1"}).status_code == 401
    assert client.post("/auth/login", json={"username": "anna", "password": "brand-new-pass-1"}).status_code == 200


def test_reset_keeps_accounts(client, admin):
    client.post("/simulate/brute-force", headers=admin)
    assert client.delete("/reset", headers=admin).status_code == 200
    assert client.get("/events", headers=admin).json() == []
    assert client.post("/auth/login", json={"username": "boss", "password": "correct-horse-1"}).status_code == 200
