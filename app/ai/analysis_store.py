import logging
import time
from datetime import datetime, timezone

from app import store
from app.core.config import AI_MODE
from app.ai.ollama_client import analyze_event

logger = logging.getLogger(__name__)


def _set_status(event_id: str, status: str):
    rec = store.get("event", event_id)
    if rec:
        rec["ai_status"] = status
        store.save("event", event_id, rec)


def run_ai_analysis(event_id: str):
    record = store.get("event", event_id)
    if not record:
        return
    started = time.perf_counter()
    _set_status(event_id, "processing")
    store.save("report", event_id, {"event_id": event_id, "status": "processing", "analysis": None})
    try:
        if AI_MODE == "demo":
            time.sleep(2)  # lets the UI show the "generating" state
        text = analyze_event(record)
        failed = not text.strip() or text.startswith("Ollama error")
        status = "failed" if failed else "completed"
    except Exception:
        logger.exception("AI analysis crashed for %s", event_id)
        text, status = "Unexpected AI analysis error. Check backend logs.", "failed"
    store.save("report", event_id, {
        "event_id": event_id, "status": status, "analysis": text, "model": AI_MODE,
        "duration_seconds": round(time.perf_counter() - started, 2),
        "completed_at": datetime.now(timezone.utc).isoformat()})
    _set_status(event_id, status)
