"""CyberSentinel log agent: watches an SSH log file and sends what it sees to the backend, live.

    python -m agent.main /var/log/auth.log
    python -m agent.main live.log --from-start --interval 5
"""
import argparse
import logging
import os
import time

from agent.aggregator import Aggregator
from agent.sender import Sender
from agent.ssh_parser import parse_line
from agent.tailer import Tailer


def run_once(tailer, agg, sender):
    """One pass: read new lines, turn them into events, try to deliver. Returns (lines, events_sent)."""
    lines = tailer.read_new_lines()
    for line in lines:
        rec = parse_line(line)
        if rec:
            agg.add(rec)
    sender.queue(agg.flush())
    sent = sender.send_pending()
    if not sender.pending:
        tailer.commit()        # safe: everything read so far has been delivered
    return len(lines), sent


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logfile")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--interval", type=float, default=10, help="seconds between checks (default 10)")
    ap.add_argument("--from-start", action="store_true", help="read the file from the beginning on the first run")
    ap.add_argument("--state", help="where to remember the position (default: next to the log file)")
    ap.add_argument("--key", default=os.getenv("INGEST_KEY", ""), help="ingest key (or set INGEST_KEY)")
    ap.add_argument("--once", action="store_true", help="process what is there, then exit")
    a = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    tailer = Tailer(a.logfile, a.state, a.from_start)
    agg, sender = Aggregator(), Sender(a.url, key=a.key)
    logging.info("watching %s -> %s (every %ss). Ctrl+C to stop.", a.logfile, a.url, a.interval)
    try:
        while True:
            lines, sent = run_once(tailer, agg, sender)
            if lines or sent:
                logging.info("read %d lines, sent %d events", lines, sent)
            if a.once:
                break
            time.sleep(a.interval)
    except KeyboardInterrupt:
        logging.info("stopped")


if __name__ == "__main__":
    main()
