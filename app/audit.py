"""Who did what, when and from where. Entries are only ever added, and DELETE /reset keeps them."""
import logging
import uuid
from datetime import datetime, timezone

from app import store

log = logging.getLogger("audit")


def record(action: str, actor: str, request=None, target: str = ""):
    """Never pass passwords, tokens or keys in here."""
    entry = {"time": datetime.now(timezone.utc).isoformat(), "action": action, "actor": actor[:64],
             "target": target[:100], "ip": request.client.host if request and request.client else "local"}
    store.save("audit", str(uuid.uuid4()), entry)
    log.info("%s actor=%r target=%r ip=%s", action, entry["actor"], entry["target"], entry["ip"])
