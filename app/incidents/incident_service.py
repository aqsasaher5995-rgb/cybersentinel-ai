import threading
import uuid
from datetime import datetime, timedelta, timezone

from app import store
from app.core.severity import severity_for
from app.intelligence.correlation_engine import is_brute_force

DEDUP_WINDOW = timedelta(minutes=15)
STATUSES = ("OPEN", "ACKNOWLEDGED", "CLOSED")
# Held while an incident is read, changed and written back, so parallel events cannot overwrite each other.
# Works within one server process only.
lock = threading.RLock()


def _severity(score: int) -> str:
    return severity_for(score)


def set_status(incident_id: str, status: str, by: str):
    with lock:
        return _set_status(incident_id, status, by)


def _set_status(incident_id: str, status: str, by: str):
    """Acknowledge, close or reopen an incident. A closed incident no longer absorbs new events:
    the next attack from the same source opens a fresh one."""
    inc = store.get("incident", incident_id)
    if inc is None:
        return None
    now = datetime.now(timezone.utc).isoformat()
    inc.update(status=status, status_changed_at=now, status_changed_by=by)
    if status == "CLOSED":
        inc["closed_at"] = now
    else:
        inc.pop("closed_at", None)
    store.save("incident", incident_id, inc)
    return inc


def create_incident(event, detections, correlation, risk_score):
    """Open an incident, or add to the one already open for the same IP and attack type.

    Without this, one attacker sending 20 events would flood the console with 20 incidents."""
    if not detections and not correlation:
        return None

    if detections:
        kind = detections[0]["type"]
        title = kind.replace("_", " ").title()
    elif is_brute_force(correlation):
        kind, title = "BRUTE_FORCE", "Brute Force"      # the same incident the single-event rule would open
    else:
        kind, title = correlation["type"], "Correlated activity"
    ip = event.get("source_ip")
    now = datetime.now(timezone.utc)

    for inc in store.all("incident", 200):
        if inc.get("status") == "CLOSED" or inc.get("source_ip") != ip or inc.get("kind") != kind:
            continue
        last = datetime.fromisoformat(inc.get("last_seen") or inc["created_at"])
        if now - last <= DEDUP_WINDOW:
            inc = {k: v for k, v in inc.items() if k != "alerts"}  # alerts are merged by the pipeline
            inc["risk_score"] = max(inc["risk_score"], risk_score)
            inc["severity"] = _severity(inc["risk_score"])
            inc["event_count"] = inc.get("event_count", 1) + 1
            inc["event_id"] = event.get("event_id")  # link to the latest event
            inc["last_seen"] = now.isoformat()
            return inc

    return {
        "incident_id": str(uuid.uuid4()),
        "event_id": event.get("event_id"),
        "source_ip": ip,
        "kind": kind,
        "title": f"{title} from {ip}",
        "target_system": event.get("target_system"),
        "risk_score": risk_score,
        "severity": _severity(risk_score),
        "status": "OPEN",
        "event_count": 1,
        "created_at": now.isoformat(),
        "last_seen": now.isoformat(),
    }
