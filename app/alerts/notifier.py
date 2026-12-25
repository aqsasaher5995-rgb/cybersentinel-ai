"""Send a Telegram message and/or an email when a high-risk event happens.

Rules that keep it useful instead of noisy:
- only events at or above ALERT_MIN_RISK send anything
- one alert per source IP and attack type every ALERT_COOLDOWN_SECONDS (a 500-attempt brute force is ONE alert)
- a failing channel never breaks event processing, and secrets are never written to the logs
"""
import logging
import smtplib
import threading
import time
from email.message import EmailMessage

import requests

from app import store
from app.core import config

log = logging.getLogger(__name__)
TIMEOUT = 10
_lock = threading.Lock()
_last_sent = {}      # (source_ip, attack type) -> unix time of the last alert


def channels() -> list:
    out = []
    if config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID:
        out.append("telegram")
    if config.SMTP_HOST and config.ALERT_EMAIL_TO and config.ALERT_EMAIL_FROM:
        out.append("email")
    return out


def _attack_name(record) -> str:
    if record["detections"]:
        return record["detections"][0]["type"]
    return (record["correlation"] or {}).get("type", "ACTIVITY")


def build_message(record) -> tuple:
    """Returns (subject, body) in plain language."""
    ev, score = record["event"], record["risk_score"]
    level = "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM"
    name = _attack_name(record).replace("_", " ").title()
    reasons = [d["reason"] for d in record["detections"]]
    if record["correlation"]:
        c = record["correlation"]
        reasons.append(f"Pattern: {c['type'].replace('_', ' ').lower()} ({c.get('count', '?')} events)")
    if record["enrichment"].get("reputation") == "suspicious":
        reasons.append("This IP has a bad reputation in threat intelligence.")
    # No line may start with "From ": mail systems put a ">" in front of such lines.
    lines = [f"{level} risk ({score}/100): {name}",
             f"Source IP: {ev['source_ip']}", f"Target: {ev.get('target_system', 'unknown')}", ""]
    lines += [f"- {r}" for r in reasons]
    if config.PUBLIC_URL:
        lines += ["", f"Details and AI report: {config.PUBLIC_URL}/#/events/{record['event_id']}"]
    return f"[CyberSentinel] {level}: {name} from {ev['source_ip']}", "\n".join(lines)


def send_telegram(subject: str, body: str):
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    r = requests.post(url, json={"chat_id": config.TELEGRAM_CHAT_ID, "text": f"{subject}\n\n{body}",
                                 "disable_web_page_preview": True}, timeout=TIMEOUT)
    r.raise_for_status()


def send_email(subject: str, body: str):
    msg = EmailMessage()
    msg["Subject"], msg["From"] = subject, config.ALERT_EMAIL_FROM
    msg["To"] = ", ".join(x.strip() for x in config.ALERT_EMAIL_TO.split(",") if x.strip())
    msg.set_content(body)
    if config.SMTP_PORT == 465:
        server = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
    else:
        server = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
    with server:
        if config.SMTP_PORT != 465:
            server.starttls()
        if config.SMTP_USER:
            server.login(config.SMTP_USER, config.SMTP_PASSWORD)
        server.send_message(msg)


def deliver(subject: str, body: str) -> dict:
    """Try every configured channel. Returns {"telegram": "sent"|"failed", ...}."""
    senders = {"telegram": send_telegram, "email": send_email}
    results = {}
    for name in channels():
        try:
            senders[name](subject, body)
            results[name] = "sent"
        except Exception as e:
            # Log only the error type: request errors can contain the bot token in the URL.
            log.error("Alert via %s failed (%s)", name, type(e).__name__)
            results[name] = "failed"
    return results


def _cooldown_ok(record) -> bool:
    key = (record["event"]["source_ip"], _attack_name(record))
    now = time.time()
    with _lock:
        if now - _last_sent.get(key, 0) < config.ALERT_COOLDOWN_SECONDS:
            return False
        _last_sent[key] = now
        return True


def notify_if_needed(event_id: str):
    """Background task, called after every processed event."""
    record = store.get("event", event_id)
    if not record or not channels():
        return None
    if record["risk_score"] < config.ALERT_MIN_RISK or not (record["detections"] or record["correlation"]):
        return None
    if not _cooldown_ok(record):
        return None
    subject, body = build_message(record)
    results = deliver(subject, body)
    store.save("notification", event_id, {"event_id": event_id, "subject": subject, "results": results,
                                          "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return results


def send_test() -> dict:
    return deliver("[CyberSentinel] Test alert",
                   "If you can read this, alerts are working. Real alerts look like this, with the attack, "
                   "the source IP, why it was flagged, and a link to the AI report.")
