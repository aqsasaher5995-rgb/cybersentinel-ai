"""Things that happen when the server starts: create the first accounts, and fill a demo with sample events."""
import copy
import logging
import time
from datetime import datetime, timedelta, timezone

from app import audit, store
from app.auth import users
from app.core import config

log = logging.getLogger(__name__)


def ensure_accounts() -> list:
    """Create the admin (and the demo analyst) from environment settings. Never touches an existing account."""
    wanted = [(config.ADMIN_USERNAME, config.ADMIN_PASSWORD, "admin")]
    if config.DEMO_MODE:
        wanted.append((config.DEMO_ANALYST_USERNAME, config.DEMO_ANALYST_PASSWORD, "analyst"))
    created = []
    for name, password, role in wanted:
        if not name or not password:
            continue
        if users.get_user(name):
            continue
        try:
            users.create_user(name, password, role, created_by="startup")
            created.append(name.strip().lower())
        except users.UserError as e:
            log.error("Startup %s account '%s' was not created: %s", role, name, e)   # never log the password
    return created


def resume_reports(event_ids: list) -> int:
    from app.ai.analysis_store import run_ai_analysis
    for event_id in event_ids:
        run_ai_analysis(event_id)
    return len(event_ids)


def purge_old_data() -> int:
    if config.RETENTION_DAYS <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)
    removed = store.purge_older_than(cutoff.isoformat())
    if removed:
        audit.record("retention_purge", "system", target=f"{removed} records older than {config.RETENTION_DAYS} days")
    return removed


def retention_loop():
    """Runs for the life of the server: once at start, then once a day."""
    while True:
        try:
            purge_old_data()
        except Exception:
            log.exception("Retention clean-up failed; will try again tomorrow")
        time.sleep(24 * 3600)


def _demo_events() -> list:
    from app.routes.ingest import SCENARIOS
    names = ("brute-force", "port-scan", "privilege-escalation", "suspicious-login", "data-exfiltration")
    events = [copy.deepcopy(SCENARIOS[n]) for n in names]
    brute = copy.deepcopy(SCENARIOS["brute-force"])
    brute.update(source_ip="45.155.205.233", target_system="SSH-Bastion")
    brute["metadata"]["attempts"] = 9
    scan = copy.deepcopy(SCENARIOS["port-scan"])
    scan.update(source_ip="91.240.118.50", target_system="API-Gateway")
    scan["metadata"]["ports_scanned"] = 64
    return events + [brute, scan]


def seed_demo() -> int:
    """In demo mode, if there are no events yet, push sample events through the real pipeline (no alerts are sent)."""
    if not config.DEMO_MODE or store.all("event", 1):
        return 0
    from app.ai.analysis_store import run_ai_analysis
    from app.pipeline.event_pipeline import process_event
    count = 0
    for payload in _demo_events():
        record = process_event(payload)
        run_ai_analysis(record["event_id"])
        count += 1
    log.info("Demo mode: created %d sample events", count)
    return count
