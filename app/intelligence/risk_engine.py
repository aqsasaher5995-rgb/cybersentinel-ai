SEVERITY_POINTS = {"LOW": 10, "MEDIUM": 30, "HIGH": 50, "CRITICAL": 65}
EVENT_BASE = {"LOGIN_FAILED": 15, "PORT_SCAN": 15, "PRIVILEGE_ESCALATION": 25,
              "LOGIN_SUCCESS": 5, "DATA_TRANSFER": 10}


def calculate_risk(event, detections, correlation, enrichment=None):
    score = EVENT_BASE.get(str(event.get("event_type", "")).upper(), 5)
    if detections:
        score += max(SEVERITY_POINTS.get(d["severity"], 10) for d in detections)
    if correlation:
        score += 25 if correlation.get("severity") == "HIGH" else 10
    if enrichment and enrichment.get("reputation") == "suspicious":
        score += 25 if enrichment.get("abuse_score", 0) >= 75 else 15
    return min(score, 100)
