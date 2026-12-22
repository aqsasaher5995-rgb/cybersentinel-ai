"""IP reputation lookup.

With ABUSEIPDB_KEY set, each public IP is checked against AbuseIPDB (real community abuse reports).
Without a key, only a tiny built-in demo list is used and everything else is "unknown", never "clean",
because an IP we did not check cannot be called clean.

Safety: results are cached for 24 hours, lookups stop at a daily limit (free plan = 1000), and any
failure (no internet, bad key, rate limit) falls back quietly so the pipeline never breaks."""
import ipaddress
import logging
import re
import threading
import time
from datetime import datetime, timezone

import requests

from app.core import config

log = logging.getLogger("threat_intel")

API_URL = "https://api.abuseipdb.com/api/v2/check"
SUSPICIOUS_SCORE = 25          # AbuseIPDB confidence score (0-100) at or above this = suspicious
CACHE_TTL = 24 * 3600
DAILY_LIMIT = 900              # stay under the free plan's 1000 checks per day
TIMEOUT = 4

DEMO_LIST = {"185.220.101.7", "45.155.205.233", "91.240.118.50"}

_cache: dict = {}
_lock = threading.Lock()
_state = {"day": None, "used": 0, "blocked_until": 0.0}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _result(ip, reputation, risk, geo, source, **extra):
    return {"ip": ip, "reputation": reputation, "risk": risk, "geo": geo, "source": source, **extra}


def _clean(text, limit=60):
    return _CONTROL.sub(" ", str(text or "")).strip()[:limit]


def _fallback(ip, why):
    """Used when we cannot or should not ask AbuseIPDB."""
    if ip in DEMO_LIST:
        return _result(ip, "suspicious", 90, "Demo list (not a live lookup)", "demo_list")
    return _result(ip, "unknown", 0, why, "unavailable")


def _block(seconds, reason):
    _state["blocked_until"] = time.time() + seconds
    log.warning("AbuseIPDB paused for %ss: %s", seconds, reason)


def enrich_ip(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return _result(ip, "unknown", 0, "Invalid IP", "unavailable")
    if not addr.is_global:
        return _result(ip, "unknown", 0, "Private or reserved address (not looked up)", "private")

    key = config.ABUSEIPDB_KEY
    if not key:
        return _fallback(ip, "Not checked (no ABUSEIPDB_KEY set)")

    now = time.time()
    with _lock:
        hit = _cache.get(ip)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
        today = datetime.now(timezone.utc).date()
        if _state["day"] != today:
            _state.update(day=today, used=0)
        if _state["used"] >= DAILY_LIMIT:
            return _fallback(ip, "Not checked (daily lookup limit reached)")
        if now < _state["blocked_until"]:
            return _fallback(ip, "Not checked (AbuseIPDB temporarily unavailable)")
        _state["used"] += 1

    try:
        r = requests.get(API_URL, headers={"Key": key, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        with _lock:
            _block(60, type(exc).__name__)
        return _fallback(ip, "Not checked (could not reach AbuseIPDB)")

    if r.status_code in (401, 403):
        with _lock:
            _block(3600, "API key rejected")
        return _fallback(ip, "Not checked (AbuseIPDB key was rejected)")
    if r.status_code == 429:
        with _lock:
            _block(3600, "rate limited")
        return _fallback(ip, "Not checked (AbuseIPDB rate limit reached)")
    if r.status_code != 200:
        with _lock:
            _block(300, f"HTTP {r.status_code}")
        return _fallback(ip, "Not checked (AbuseIPDB error)")

    try:
        d = r.json()["data"]
        score = int(d.get("abuseConfidenceScore", 0))
        reports = int(d.get("totalReports", 0))
    except (ValueError, KeyError, TypeError):
        with _lock:
            _block(300, "unexpected response")
        return _fallback(ip, "Not checked (unexpected AbuseIPDB response)")

    country, isp = _clean(d.get("countryCode"), 4), _clean(d.get("isp"))
    geo = " · ".join(x for x in (country, isp, f"abuse score {score}/100", f"{reports} reports") if x)
    result = _result(ip, "suspicious" if score >= SUSPICIOUS_SCORE else "clean", score, geo, "abuseipdb",
                     abuse_score=score, total_reports=reports, country_code=country, isp=isp)
    with _lock:
        _cache[ip] = (time.time(), result)
    return result
