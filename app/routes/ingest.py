import ipaddress
import random
import re
from typing import Any, Dict, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator

from app import audit, store
from app.ai.analysis_store import run_ai_analysis
from app.alerts.notifier import notify_if_needed
from app.core.severity import HIGH_MIN
from app.incidents import incident_service
from app.auth.deps import get_current_user, require_admin, require_ingest, require_simulator
from app.detection.engine import RULES
from app.pipeline.event_pipeline import process_event

router = APIRouter()


NUMERIC_FIELDS = ("attempts", "ports_scanned", "megabytes")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class SecurityEvent(BaseModel):
    event_type: str
    source_ip: str
    target_system: str = "unknown"
    severity_hint: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "LOW"
    metadata: Dict[str, Any] = {}

    @field_validator("event_type")
    @classmethod
    def _event_type(cls, v: str) -> str:
        v = v.strip().upper()
        if not re.fullmatch(r"[A-Z_]{3,40}", v):
            raise ValueError("event_type must be 3-40 letters or underscores, e.g. LOGIN_FAILED")
        return v

    @field_validator("source_ip")
    @classmethod
    def _source_ip(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError:
            raise ValueError("source_ip must be a valid IPv4 or IPv6 address")

    @field_validator("target_system")
    @classmethod
    def _target(cls, v: str) -> str:
        v = _CONTROL.sub(" ", v).strip()
        if not 1 <= len(v) <= 100:
            raise ValueError("target_system must be 1-100 characters")
        return v

    @field_validator("severity_hint", mode="before")
    @classmethod
    def _hint(cls, v):
        return v.strip().upper() if isinstance(v, str) else v

    @field_validator("metadata")
    @classmethod
    def _metadata(cls, m: dict) -> dict:
        if len(m) > 20:
            raise ValueError("metadata can have at most 20 keys")
        clean = {}
        for k, v in m.items():
            if len(str(k)) > 40:
                raise ValueError("metadata keys must be 40 characters or fewer")
            if isinstance(v, str):
                v = _CONTROL.sub(" ", v)[:200]
            elif v is not None and not isinstance(v, (bool, int, float)):
                raise ValueError(f"metadata '{k}' must be a string, number, boolean or null")
            if k in NUMERIC_FIELDS:
                if isinstance(v, bool) or v is None:
                    raise ValueError(f"metadata '{k}' must be a number")
                try:
                    v = float(v)
                except (TypeError, ValueError):
                    raise ValueError(f"metadata '{k}' must be a number")
                if not 0 <= v <= 10_000_000:
                    raise ValueError(f"metadata '{k}' must be between 0 and 10,000,000")
                v = int(v)
            clean[str(k)] = v
        return clean


SCENARIOS = {
    "brute-force": {"event_type": "LOGIN_FAILED", "source_ip": "185.220.101.7", "target_system": "VPN-Gateway",
                    "severity_hint": "HIGH", "metadata": {"attempts": 14}},
    "port-scan": {"event_type": "PORT_SCAN", "source_ip": "45.155.205.233", "target_system": "Web-DMZ",
                  "severity_hint": "MEDIUM", "metadata": {"ports_scanned": 240}},
    "privilege-escalation": {"event_type": "PRIVILEGE_ESCALATION", "source_ip": "10.4.2.31",
                             "target_system": "DB-Server-02", "severity_hint": "CRITICAL",
                             "metadata": {"account": "svc-backup"}},
    "suspicious-login": {"event_type": "LOGIN_SUCCESS", "source_ip": "91.240.118.50",
                         "target_system": "Mail-Server", "severity_hint": "MEDIUM",
                         "metadata": {"new_country": True, "country": "Romania"}},
    "data-exfiltration": {"event_type": "DATA_TRANSFER", "source_ip": "10.4.2.77", "target_system": "File-Server",
                          "severity_hint": "HIGH", "metadata": {"megabytes": 1800, "external": True}},
}


def _ingest(payload: dict, tasks: BackgroundTasks):
    record = process_event(payload)
    tasks.add_task(run_ai_analysis, record["event_id"])
    tasks.add_task(notify_if_needed, record["event_id"])
    return record


@router.post("/ingest", dependencies=[Depends(require_ingest)])
def ingest_event(event: SecurityEvent, tasks: BackgroundTasks):
    return _ingest(event.model_dump(), tasks)


@router.post("/simulate/{scenario}", dependencies=[Depends(require_simulator)])
def simulate(scenario: str, tasks: BackgroundTasks):
    if scenario not in SCENARIOS:
        raise HTTPException(404, f"Unknown scenario. Try: {', '.join(SCENARIOS)}")
    payload = {**SCENARIOS[scenario], "metadata": dict(SCENARIOS[scenario]["metadata"])}
    if scenario == "brute-force":
        payload["metadata"]["attempts"] = random.randint(8, 30)
    return _ingest(payload, tasks)


@router.get("/scenarios", dependencies=[Depends(get_current_user)])
def scenarios():
    return list(SCENARIOS)


@router.get("/events", dependencies=[Depends(get_current_user)])
def list_events():
    return store.all("event")


@router.get("/events/{event_id}", dependencies=[Depends(get_current_user)])
def get_event(event_id: str):
    rec = store.get("event", event_id)
    if not rec:
        raise HTTPException(404, "Event not found")
    return rec


class IncidentUpdate(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "CLOSED"]


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, body: IncidentUpdate, request: Request, admin: dict = Depends(require_admin)):
    inc = incident_service.set_status(incident_id, body.status, admin["username"])
    if inc is None:
        raise HTTPException(404, "No such incident")
    audit.record(f"incident_{body.status.lower()}", admin["username"], request, incident_id)
    return inc


@router.get("/incidents", dependencies=[Depends(get_current_user)])
def list_incidents():
    return store.all("incident")


@router.get("/rules", dependencies=[Depends(get_current_user)])
def rules():
    hits = store.detection_counts()
    return [{**r, "hits": hits.get(r["id"], 0)} for r in RULES]


@router.get("/ai-analysis/{event_id}", dependencies=[Depends(get_current_user)])
def get_ai_analysis(event_id: str):
    rep = store.get("report", event_id)
    if not rep:
        raise HTTPException(404, "AI analysis not found for this event ID")
    return rep


@router.get("/reports", dependencies=[Depends(get_current_user)])
def list_reports():
    return store.all("report")


@router.get("/stats", dependencies=[Depends(get_current_user)])
def stats():
    """Exact totals, counted by the database. The lists the pages show are capped at 500 rows, these numbers are not."""
    return {
        "events": store.count("event"),
        "high_risk": store.count("event", "$.risk_score", ">=", HIGH_MIN),
        "open_incidents": store.count("incident", "$.status", "!=", "CLOSED"),
        "reports_ready": store.count("event", "$.ai_status", "=", "completed"),
        "by_type": store.group_count("event", "$.event.event_type"),
        "by_severity": store.group_count("incident", "$.severity"),
    }


@router.delete("/reset")
def reset(request: Request, admin: dict = Depends(require_admin)):
    """Admin only. Clears events, incidents and reports. User accounts are kept."""
    store.clear()
    audit.record("data_reset", admin["username"], request)
    return {"status": "cleared"}
