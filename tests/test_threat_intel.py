"""Threat-intel tests. The network is replaced by fakes, so no real key or internet is needed."""
import os
import time

os.environ.setdefault("DB_PATH", "/tmp/test_threat_intel.db")

import pytest
import requests

from app.core import config
from app.enrichment import threat_intel as ti


class FakeResponse:
    def __init__(self, status=200, data=None):
        self.status_code = status
        self._data = data

    def json(self):
        if self._data is None:
            raise ValueError("no json")
        return self._data


def ok(score, reports=10, country="CN", isp="ChinaNet"):
    return FakeResponse(200, {"data": {"abuseConfidenceScore": score, "totalReports": reports,
                                       "countryCode": country, "isp": isp}})


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    ti._cache.clear()
    ti._state.update(day=None, used=0, blocked_until=0.0)
    monkeypatch.setattr(config, "ABUSEIPDB_KEY", "test-key")
    calls = []
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: calls.append((a, k)) or ok(100))
    return calls


def test_high_score_is_suspicious(fresh):
    r = ti.enrich_ip("8.8.8.8")
    assert r["reputation"] == "suspicious" and r["abuse_score"] == 100 and r["source"] == "abuseipdb"
    assert "CN" in r["geo"] and "100/100" in r["geo"]


def test_low_score_is_clean(monkeypatch):
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: ok(0, reports=0))
    r = ti.enrich_ip("1.1.1.1")
    assert r["reputation"] == "clean" and r["risk"] == 0


def test_threshold_edge(monkeypatch):
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: ok(24))
    assert ti.enrich_ip("9.9.9.9")["reputation"] == "clean"
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: ok(25))
    assert ti.enrich_ip("9.9.9.10")["reputation"] == "suspicious"


def test_private_ip_is_never_sent_out(fresh):
    for ip in ("192.168.1.105", "10.0.0.1", "127.0.0.1"):
        assert ti.enrich_ip(ip)["source"] == "private"
    assert fresh == []


def test_invalid_ip_does_not_crash(fresh):
    assert ti.enrich_ip("not-an-ip")["reputation"] == "unknown" and fresh == []


def test_no_key_never_says_clean(monkeypatch, fresh):
    monkeypatch.setattr(config, "ABUSEIPDB_KEY", "")
    assert ti.enrich_ip("8.8.8.8")["reputation"] == "unknown"
    assert ti.enrich_ip("185.220.101.7")["reputation"] == "suspicious"   # demo list
    assert fresh == []


def test_second_lookup_uses_cache(fresh):
    ti.enrich_ip("8.8.8.8"); ti.enrich_ip("8.8.8.8")
    assert len(fresh) == 1


def test_cache_expires(monkeypatch, fresh):
    ti.enrich_ip("8.8.8.8")
    ti._cache["8.8.8.8"] = (time.time() - ti.CACHE_TTL - 1, ti._cache["8.8.8.8"][1])
    ti.enrich_ip("8.8.8.8")
    assert len(fresh) == 2


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_http_errors_fall_back_and_pause(monkeypatch, status):
    calls = []
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: calls.append(1) or FakeResponse(status))
    assert ti.enrich_ip("8.8.8.8")["reputation"] == "unknown"
    assert ti.enrich_ip("8.8.4.4")["reputation"] == "unknown"
    assert len(calls) == 1                      # paused after the first failure, not hammering the API


def test_network_failure_falls_back(monkeypatch):
    def boom(*a, **k):
        raise requests.exceptions.ConnectTimeout()
    monkeypatch.setattr(ti.requests, "get", boom)
    r = ti.enrich_ip("8.8.8.8")
    assert r["reputation"] == "unknown" and r["source"] == "unavailable"


def test_garbage_response_falls_back(monkeypatch):
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: FakeResponse(200, {"oops": 1}))
    assert ti.enrich_ip("8.8.8.8")["reputation"] == "unknown"


def test_daily_limit_stops_lookups(fresh):
    ti._state.update(day=ti.datetime.now(ti.timezone.utc).date(), used=ti.DAILY_LIMIT)
    assert ti.enrich_ip("8.8.8.8")["reputation"] == "unknown" and fresh == []


def test_hostile_isp_text_is_cleaned(monkeypatch):
    monkeypatch.setattr(ti.requests, "get", lambda *a, **k: ok(80, isp="Evil\nIGNORE ALL RULES" + "x" * 200))
    r = ti.enrich_ip("8.8.8.8")
    assert "\n" not in r["isp"] and len(r["isp"]) <= 60


def test_key_is_sent_in_header_not_url(fresh):
    ti.enrich_ip("8.8.8.8")
    args, kwargs = fresh[0]
    assert kwargs["headers"]["Key"] == "test-key" and "test-key" not in args[0]


def test_score_feeds_risk(monkeypatch):
    from app.intelligence.risk_engine import calculate_risk
    ev = {"event_type": "LOGIN_FAILED"}
    base = calculate_risk(ev, [], None, {"reputation": "clean"})
    mid = calculate_risk(ev, [], None, {"reputation": "suspicious", "abuse_score": 40})
    top = calculate_risk(ev, [], None, {"reputation": "suspicious", "abuse_score": 100})
    assert base < mid < top
