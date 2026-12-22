import uuid


def create_alert(event, detections):
    return [
        {"alert_id": str(uuid.uuid4()), "event_id": event.get("event_id"), "type": d["type"],
         "severity": d["severity"], "reason": d["reason"], "status": "OPEN"}
        for d in detections
    ]
