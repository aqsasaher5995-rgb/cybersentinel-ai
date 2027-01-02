import uuid
from datetime import datetime, timezone

from app import store
from app.detection.engine import BRUTE_FORCE_ATTEMPTS, detect_event
from app.alerts.alert_service import create_alert
from app.enrichment.threat_intel import enrich_ip
from app.intelligence.correlation_engine import CorrelationEngine
from app.intelligence.risk_engine import calculate_risk
from app.incidents import incident_service
from app.incidents.incident_service import create_incident

corr_engine = CorrelationEngine()


def process_event(event: dict):
    event["event_id"] = str(uuid.uuid4())
    event["event_type"] = str(event["event_type"]).upper()

    detections = detect_event(event)
    enrichment = enrich_ip(event["source_ip"])          # may call the network, so it stays outside the lock

    with incident_service.lock:
        return _correlate_and_store(event, detections, enrichment)


def _correlate_and_store(event: dict, detections: list, enrichment: dict):
    failed_before = corr_engine.recent_failed_attempts(event["source_ip"])
    if event["event_type"] == "LOGIN_SUCCESS" and failed_before >= BRUTE_FORCE_ATTEMPTS:
        detections.insert(0, {"type": "BRUTE_FORCE_SUCCESS", "severity": "CRITICAL",
                              "reason": f"Login succeeded after {failed_before} failed attempts"})

    corr_engine.add_event(event)
    correlation = corr_engine.detect_patterns(event)
    alerts = create_alert(event, detections, correlation)

    risk_score = calculate_risk(event, detections, correlation, enrichment)
    incident = create_incident(event, detections, correlation, risk_score)

    record = {
        "event_id": event["event_id"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "detections": detections,
        "alerts": alerts,
        "correlation": correlation,
        "enrichment": enrichment,
        "risk_score": risk_score,
        "incident": incident,
        "ai_status": "pending",
    }
    store.save("event", record["event_id"], record)
    if incident:
        previous = store.get("incident", incident["incident_id"])
        all_alerts = (previous.get("alerts", []) if previous else []) + alerts
        store.save("incident", incident["incident_id"], {**incident, "alerts": all_alerts})
    return record
