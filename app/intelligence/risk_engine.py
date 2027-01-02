from app.core.severity import CRITICAL_MIN
from app.intelligence.correlation_engine import is_brute_force

SEVERITY_POINTS = {"LOW": 10, "MEDIUM": 30, "HIGH": 50, "CRITICAL": 65}
EVENT_BASE = {"LOGIN_FAILED": 15, "PORT_SCAN": 15, "PRIVILEGE_ESCALATION": 25,
              "LOGIN_SUCCESS": 5, "DATA_TRANSFER": 10}


def calculate_risk(event, detections, correlation, enrichment=None):
    score = EVENT_BASE.get(str(event.get("event_type", "")).upper(), 5)
    if detections:
        score += max(SEVERITY_POINTS.get(d["severity"], 10) for d in detections)
    if correlation:
        if is_brute_force(correlation) and not detections:
            score += SEVERITY_POINTS["HIGH"]      # the weight the single-event rule would have given these same attempts
        else:
            score += 25 if correlation.get("severity") == "HIGH" else 10
    if enrichment and enrichment.get("reputation") == "suspicious":
        score += 25 if enrichment.get("abuse_score", 0) >= 75 else 15
    if any(d.get("type") == "BRUTE_FORCE_SUCCESS" for d in detections or []):
        score = max(score, CRITICAL_MIN)              # a probable break-in is never less than CRITICAL
    return min(score, 100)
