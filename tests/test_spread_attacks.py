"""A slow attack must not score lower than the same number of failed logins sent at once."""
import pytest

from app.core.severity import HIGH_MIN
from app.detection.engine import BRUTE_FORCE_ATTEMPTS


def send(client, admin, ip, attempts):
    return client.post("/ingest", json={"event_type": "LOGIN_FAILED", "source_ip": ip,
                                        "metadata": {"attempts": attempts}}, headers=admin).json()


def test_same_attempts_same_score_however_they_are_split(client, admin):
    whole = send(client, admin, "9.9.9.1", 8)
    send(client, admin, "9.9.9.2", 4)
    split = send(client, admin, "9.9.9.2", 4)
    assert whole["risk_score"] == split["risk_score"] == HIGH_MIN
    assert whole["incident"]["severity"] == split["incident"]["severity"] == "HIGH"
    assert whole["incident"]["title"].startswith("Brute Force") and split["incident"]["title"].startswith("Brute Force")


@pytest.mark.parametrize("pieces", [[4, 4], [2, 2, 2, 2], [1] * 8, [3, 3, 2]])
def test_any_way_of_splitting_eight_attempts_reaches_high(client, admin, pieces):
    last = None
    for n in pieces:
        last = send(client, admin, "9.9.9.3", n)
    assert last["risk_score"] >= HIGH_MIN and last["incident"]["severity"] in ("HIGH", "CRITICAL")


def test_below_the_threshold_stays_medium(client, admin):
    """Three single failed logins is someone mistyping a password, not a brute force."""
    for _ in range(3):
        r = send(client, admin, "9.9.9.4", 1)
    assert r["correlation"]["attempts"] == 3 < BRUTE_FORCE_ATTEMPTS
    assert r["risk_score"] < HIGH_MIN and r["incident"]["severity"] == "MEDIUM"
    assert r["incident"]["title"].startswith("Correlated activity")


def test_spread_attack_joins_the_brute_force_incident(client, admin):
    send(client, admin, "9.9.9.5", 4)
    send(client, admin, "9.9.9.5", 4)                 # spread: correlation opens 'Brute Force'
    send(client, admin, "9.9.9.5", 9)                 # now a single event also breaks the rule: same incident
    inc = client.get("/incidents", headers=admin).json()
    assert len(inc) == 1 and inc[0]["title"] == "Brute Force from 9.9.9.5" and inc[0]["event_count"] == 2


def test_rule_and_correlation_are_not_double_counted(client, admin):
    """When the rule already fired, correlation must not stack a second +50 on top."""
    send(client, admin, "9.9.9.6", 4)
    r = send(client, admin, "9.9.9.6", 9)
    assert r["detections"] and r["risk_score"] <= 100
    alone = send(client, admin, "9.9.9.7", 9)
    assert r["risk_score"] - alone["risk_score"] <= 25    # only the normal correlation bonus


def test_report_for_spread_attack_is_honest(client, admin):
    send(client, admin, "9.9.9.8", 4)
    r = send(client, admin, "9.9.9.8", 4)
    text = client.get(f"/ai-analysis/{r['event_id']}", headers=admin).json()["analysis"]
    assert "8 failed login attempts across 2 events" in text
    assert "may be benign" not in text and "likely brute-force attempt" in text


def test_report_for_weak_correlation_keeps_its_caution(client, admin):
    for _ in range(3):
        r = send(client, admin, "9.9.9.9", 1)
    text = client.get(f"/ai-analysis/{r['event_id']}", headers=admin).json()["analysis"]
    assert "may be benign" in text


def test_rule_text_and_code_use_the_same_number():
    from app.detection.engine import RULES
    rule = next(r for r in RULES if r["id"] == "BRUTE_FORCE")
    assert str(BRUTE_FORCE_ATTEMPTS) in rule["logic"]


# ---- alerts: a spread-out attack must be reported like a single-event one -------------------------------
from app.alerts import notifier                      # noqa: E402
from app.core import config                          # noqa: E402


@pytest.fixture
def phone(monkeypatch):
    """Telegram is 'configured'; every message is captured instead of sent."""
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRET-TOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    box = []
    monkeypatch.setattr(notifier, "send_telegram", lambda subject, body: box.append((subject, body)))
    return box


def test_spread_attack_sends_a_phone_alert_once_it_adds_up(client, admin, phone):
    send(client, admin, "9.8.7.1", 4)
    assert phone == []                                  # 4 attempts so far: below the brute-force bar
    send(client, admin, "9.8.7.1", 4)
    assert len(phone) == 1 and "9.8.7.1" in phone[0][0] and "HIGH" in phone[0][0]


def test_weak_correlation_sends_no_phone_alert(client, admin, phone):
    for _ in range(3):
        send(client, admin, "9.8.7.2", 1)
    assert phone == []


def test_incident_from_correlation_is_not_shown_with_zero_alerts(client, admin):
    send(client, admin, "9.8.7.3", 4)
    send(client, admin, "9.8.7.3", 4)
    inc = client.get("/incidents", headers=admin).json()[0]
    assert len(inc["alerts"]) == 1
    assert inc["alerts"][0]["type"] == "BRUTE_FORCE_CLUSTER" and inc["alerts"][0]["severity"] == "HIGH"
    assert "8 failed login attempts across 2 events" in inc["alerts"][0]["reason"]


def test_a_rule_match_does_not_also_add_a_correlation_alert(client, admin):
    send(client, admin, "9.8.7.4", 4)
    r = send(client, admin, "9.8.7.4", 9)               # the rule fires here; correlation is also present
    assert [a["type"] for a in r["alerts"]] == ["BRUTE_FORCE"]
