"""Collect parsed log records and turn them into events for POST /ingest.

Failed logins from one IP are combined into ONE LOGIN_FAILED event carrying the real attempt count."""


class Aggregator:
    def __init__(self):
        self.failures = {}
        self.successes = []

    def add(self, rec):
        if rec["kind"] == "ACCEPTED":
            self.successes.append(rec)
            return
        g = self.failures.setdefault(rec["ip"], {"attempts": 0, "users": set(), "host": rec["host"],
                                                 "first": rec["time"], "last": rec["time"]})
        g["attempts"] += 1
        g["users"].add(rec["user"])
        g["last"] = max(g["last"], rec["time"])
        g["first"] = min(g["first"], rec["time"])

    def flush(self):
        events = []
        for r in self.successes:
            events.append({"event_type": "LOGIN_SUCCESS", "source_ip": r["ip"], "target_system": r["host"],
                           "severity_hint": "LOW", "metadata": {"user": r["user"], "source": "agent"}})
        for ip, g in self.failures.items():
            events.append({"event_type": "LOGIN_FAILED", "source_ip": ip, "target_system": g["host"],
                           "severity_hint": "HIGH" if g["attempts"] >= 5 else "LOW",
                           "metadata": {"attempts": g["attempts"], "distinct_users": len(g["users"]),
                                        "sample_user": sorted(g["users"])[0],
                                        "window_seconds": int((g["last"] - g["first"]).total_seconds()),
                                        "source": "agent"}})
        self.failures, self.successes = {}, []
        return events
