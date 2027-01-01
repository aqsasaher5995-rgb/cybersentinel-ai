import uuid

from app.intelligence.correlation_engine import describe


def create_alert(event, detections, correlation=None):
    """One alert per rule that fired. If no rule fired but the correlation engine found a pattern
    (for example failed logins spread over several events), that pattern is the alert, so the incident it opens is never empty."""
    alerts = [
        {"alert_id": str(uuid.uuid4()), "event_id": event.get("event_id"), "type": d["type"],
         "severity": d["severity"], "reason": d["reason"], "status": "OPEN"}
        for d in detections
    ]
    if not alerts and correlation:
        alerts.append({"alert_id": str(uuid.uuid4()), "event_id": event.get("event_id"), "type": correlation["type"],
                       "severity": correlation["severity"], "reason": describe(correlation), "status": "OPEN"})
    return alerts
