import uuid
from datetime import datetime, timedelta, timezone

from app import store

DEDUP_WINDOW = timedelta(minutes=15)


def _severity(score: int) -> str:
    return "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM" if score >= 40 else "LOW"


def create_incident(event, detections, correlation, risk_score):
    """Open an incident, or add to the one already open for the same IP and attack type.

    Without this, one attacker sending 20 events would flood the console with 20 incidents."""
    if not detections and not correlation:
        return None

    kind = detections[0]["type"] if detections else correlation["type"]
    title = detections[0]["type"].replace("_", " ").title() if detections else "Correlated activity"
    ip = event.get("source_ip")
    now = datetime.now(timezone.utc)

    for inc in store.all("incident", 200):
        if inc.get("status") != "OPEN" or inc.get("source_ip") != ip or inc.get("kind") != kind:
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
