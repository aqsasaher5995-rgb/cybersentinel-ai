"""One definition of HIGH/MEDIUM/LOW, used everywhere. These tests fail if two parts of the system disagree again."""
import copy
import pathlib
import re

import pytest

from app.ai.ollama_client import demo_report
from app.alerts.notifier import build_message
from app.core import config
from app.core.severity import CRITICAL_MIN, HIGH_MIN, MEDIUM_MIN, severity_for
from app.incidents.incident_service import _severity

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("score,expected", [
    (0, "LOW"), (39, "LOW"), (40, "MEDIUM"), (64, "MEDIUM"),
    (65, "HIGH"), (84, "HIGH"), (85, "CRITICAL"), (100, "CRITICAL"),
])
def test_boundaries(score, expected):
    assert severity_for(score) == expected


def _record(client, admin):
    return client.post("/ingest", json={"event_type": "LOGIN_FAILED", "source_ip": "8.8.8.8",
                                        "metadata": {"attempts": 9}}, headers=admin).json()


def test_every_part_of_the_system_agrees_for_every_score(client, admin):
    base = _record(client, admin)
    for score in range(0, 101):
        want = severity_for(score)
        rec = copy.deepcopy(base)
        rec["risk_score"] = score
        subject, body = build_message(rec)
        assert _severity(score) == want, score
        assert f"[CyberSentinel] {want}:" in subject, score                                   # alert message
        assert f"\n{want.title()}\n" in demo_report(rec), score                              # AI report


def test_frontend_colours_use_the_same_numbers():
    """soc-dashboard/src/api.js repeats the thresholds (the browser cannot import Python), so check it matches."""
    js = (ROOT / "soc-dashboard/src/api.js").read_text()
    m = re.search(r"riskLevel = \(n\) => \(n >= (\d+) \? \"critical\" : n >= (\d+) \? \"high\" : n >= (\d+) \? \"medium\"", js)
    assert m, "riskLevel() in api.js changed shape; update this test and severity.py together"
    assert tuple(map(int, m.groups())) == (CRITICAL_MIN, HIGH_MIN, MEDIUM_MIN)


def test_dashboard_counter_agrees_with_incident_severity(client, admin):
    """The bug seen on a real dashboard: a HIGH incident (risk 65) while 'High-risk events' said 0."""
    r = client.post("/ingest", json={"event_type": "LOGIN_FAILED", "source_ip": "8.8.8.8",
                                     "metadata": {"attempts": 9}}, headers=admin).json()
    assert r["risk_score"] == HIGH_MIN and r["incident"]["severity"] == "HIGH"
    stats = client.get("/stats", headers=admin).json()
    assert stats["high_risk"] == 1 and stats["by_severity"] == {"HIGH": 1}


def test_a_low_event_is_not_counted_as_high_risk(client, admin):
    client.post("/ingest", json={"event_type": "LOGIN_FAILED", "source_ip": "8.8.8.8", "metadata": {"attempts": 1}}, headers=admin)
    assert client.get("/stats", headers=admin).json()["high_risk"] == 0


def test_alerts_start_where_high_starts():
    """A HIGH incident must be allowed to send an alert; a MEDIUM one must not by default."""
    assert config.ALERT_MIN_RISK == HIGH_MIN
