import logging

import pytest

from app.alerts import notifier
from app.core import config

KEY = {"X-Ingest-Key": "agent-key-123"}


def brute(ip="185.220.101.7", attempts=14):
    return {"event_type": "LOGIN_FAILED", "source_ip": ip, "target_system": "web-1",
            "severity_hint": "HIGH", "metadata": {"attempts": attempts}}


@pytest.fixture
def sent(monkeypatch):
    """Telegram is 'configured' and every message is captured instead of sent."""
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRET-TOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    monkeypatch.setattr(config, "PUBLIC_URL", "https://soc.example.com")
    box = []
    monkeypatch.setattr(notifier, "send_telegram", lambda subject, body: box.append((subject, body)))
    return box


def test_high_risk_event_sends_an_alert_with_a_link(client, sent):
    r = client.post("/ingest", json=brute(), headers=KEY).json()
    assert len(sent) == 1
    subject, body = sent[0]
    assert "185.220.101.7" in subject and "Brute Force" in subject
    assert f"https://soc.example.com/#/events/{r['event_id']}" in body


def test_no_line_of_the_message_starts_with_from(client, sent):
    client.post("/ingest", json=brute(), headers=KEY)
    body = sent[0][1]
    assert not any(line.startswith("From ") for line in body.splitlines())
    assert "Source IP: 185.220.101.7" in body and "Target: web-1" in body


def test_low_risk_event_sends_nothing(client, sent):
    client.post("/ingest", json=brute(attempts=2), headers=KEY)
    assert sent == []


def test_same_attacker_is_one_alert_not_many(client, sent):
    for _ in range(4):
        client.post("/ingest", json=brute(), headers=KEY)
    assert len(sent) == 1
    client.post("/ingest", json=brute(ip="45.155.205.233"), headers=KEY)
    assert len(sent) == 2            # a different attacker is a new alert


def test_cooldown_can_be_turned_off(client, sent, monkeypatch):
    monkeypatch.setattr(config, "ALERT_COOLDOWN_SECONDS", 0)
    client.post("/ingest", json=brute(), headers=KEY)
    client.post("/ingest", json=brute(), headers=KEY)
    assert len(sent) == 2


def test_no_channel_configured_does_nothing(client):
    r = client.post("/ingest", json=brute(), headers=KEY)
    assert r.status_code == 200 and notifier.channels() == []


def test_one_failing_channel_does_not_block_the_other_or_the_event(client, monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRET-TOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(config, "ALERT_EMAIL_TO", "me@example.com")
    monkeypatch.setattr(config, "ALERT_EMAIL_FROM", "bot@example.com")
    mails = []

    def boom(subject, body):
        raise RuntimeError("down")
    monkeypatch.setattr(notifier, "send_telegram", boom)
    monkeypatch.setattr(notifier, "send_email", lambda s, b: mails.append(s))
    r = client.post("/ingest", json=brute(), headers=KEY)
    assert r.status_code == 200 and len(mails) == 1
    hist = notifier.store.all("notification")
    assert hist[0]["results"] == {"telegram": "failed", "email": "sent"}


def test_bot_token_never_reaches_the_logs(client, monkeypatch, caplog):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRET-TOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")

    def leaky(subject, body):
        raise RuntimeError("POST https://api.telegram.org/bot123:SECRET-TOKEN/sendMessage failed")
    monkeypatch.setattr(notifier, "send_telegram", leaky)
    with caplog.at_level(logging.DEBUG):
        client.post("/ingest", json=brute(), headers=KEY)
    assert "SECRET-TOKEN" not in caplog.text


def test_channels_and_history_need_login(client, analyst):
    assert client.get("/alerts/channels").status_code == 401
    assert client.get("/alerts/channels", headers=analyst).json()["channels"] == []
    assert client.get("/alerts/history", headers=analyst).status_code == 200


def test_test_alert_is_admin_only_and_needs_a_channel(client, admin, analyst, sent):
    assert client.post("/alerts/test").status_code == 401
    assert client.post("/alerts/test", headers=analyst).status_code == 403
    r = client.post("/alerts/test", headers=admin)
    assert r.status_code == 200 and r.json()["results"] == {"telegram": "sent"}
    assert sent[-1][0].endswith("Test alert")


def test_test_alert_without_channel_explains_what_to_do(client, admin):
    r = client.post("/alerts/test", headers=admin)
    assert r.status_code == 400 and ".env" in r.json()["detail"]
