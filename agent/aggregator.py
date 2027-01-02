"""Collect parsed log records and turn them into events for POST /ingest.

Failed logins from one IP are combined into ONE LOGIN_FAILED event carrying the real attempt count."""


class Aggregator:
    def __init__(self):
        self.failures = {}
        self.ready = []          # events already in their final order

    def add(self, rec):
        if rec["kind"] == "ACCEPTED":
            if rec["ip"] in self.failures:          # failures that came first must be sent first
                self.ready.append(self._failed(rec["ip"], self.failures.pop(rec["ip"])))
            self.ready.append({"event_type": "LOGIN_SUCCESS", "source_ip": rec["ip"], "target_system": rec["host"],
                               "severity_hint": "LOW", "metadata": {"user": rec["user"], "source": "agent"}})
            return
        g = self.failures.setdefault(rec["ip"], {"attempts": 0, "users": set(), "host": rec["host"],
                                                 "first": rec["time"], "last": rec["time"]})
        g["attempts"] += 1
        g["users"].add(rec["user"])
        g["last"] = max(g["last"], rec["time"])
        g["first"] = min(g["first"], rec["time"])

    def _failed(self, ip, g):
        return {"event_type": "LOGIN_FAILED", "source_ip": ip, "target_system": g["host"],
                "severity_hint": "HIGH" if g["attempts"] >= 5 else "LOW",
                "metadata": {"attempts": g["attempts"], "distinct_users": len(g["users"]),
                             "sample_user": sorted(g["users"])[0],
                             "window_seconds": int((g["last"] - g["first"]).total_seconds()),
                             "source": "agent"}}

    def flush(self):
        events = self.ready + [self._failed(ip, g) for ip, g in self.failures.items()]
        self.failures, self.ready = {}, []
        return events
