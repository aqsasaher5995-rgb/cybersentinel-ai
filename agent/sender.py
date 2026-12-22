"""Deliver events to the backend without losing them when it is briefly down."""
import logging

import requests

log = logging.getLogger("agent")
MAX_PENDING = 1000


class Sender:
    def __init__(self, url, post=requests.post, timeout=15, key=""):
        self.url, self.post, self.timeout = url.rstrip("/"), post, timeout
        self.headers = {"X-Ingest-Key": key} if key else {}
        self.pending = []

    def queue(self, events):
        self.pending.extend(events)
        if len(self.pending) > MAX_PENDING:
            dropped = len(self.pending) - MAX_PENDING
            self.pending = self.pending[dropped:]
            log.warning("backend unreachable for too long, dropped %d oldest events", dropped)

    def send_pending(self):
        """Send in order. Stops at the first connection/server problem and keeps the rest for next time.
        An event the backend rejects as invalid (4xx) is dropped, since retrying it can never work."""
        sent = 0
        while self.pending:
            try:
                r = self.post(f"{self.url}/ingest", json=self.pending[0], headers=self.headers, timeout=self.timeout)
            except requests.RequestException as exc:
                log.warning("cannot reach %s (%s); will retry, %d queued", self.url, type(exc).__name__, len(self.pending))
                break
            if r.status_code in (401, 403):
                log.error("backend refused the key (%s). Check INGEST_KEY on both sides.", r.status_code)
                break
            if r.status_code >= 500:
                log.warning("backend error %s; will retry, %d queued", r.status_code, len(self.pending))
                break
            if r.status_code != 200:
                log.warning("backend rejected an event (%s): %s", r.status_code, r.text[:120])
            else:
                sent += 1
            self.pending.pop(0)
        return sent
