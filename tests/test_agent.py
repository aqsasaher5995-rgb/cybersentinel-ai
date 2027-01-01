"""Tests for the live log agent. No network and no real server needed."""
from datetime import datetime

import requests

from agent.aggregator import Aggregator
from agent.main import run_once
from agent.sender import MAX_PENDING, Sender
from agent.ssh_parser import parse_line
from agent.tailer import Tailer

FAIL = "Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 5.36.59.76 port 38926 ssh2"
INVALID = "Dec 10 06:55:47 LabSZ sshd[1]: Failed password for invalid user admin from 5.36.59.76 port 1 ssh2"
OK = "Dec 10 09:32:20 LabSZ sshd[2]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2"
NOW = datetime(2026, 12, 22, 12, 0, 0)


# ---- parser
def test_parses_failed_login():
    r = parse_line(FAIL, NOW)
    assert (r["kind"], r["user"], r["ip"], r["host"]) == ("FAILED", "root", "5.36.59.76", "LabSZ")


def test_parses_invalid_user_and_success():
    assert parse_line(INVALID, NOW)["user"] == "admin"
    assert parse_line(OK, NOW)["kind"] == "ACCEPTED"
    assert parse_line("Dec  1 06:55:46 h sshd[1]: Accepted publickey for bob from 1.2.3.4 port 22 ssh2", NOW)["user"] == "bob"


def test_ignores_other_lines_and_garbage():
    for line in ["", "garbage", "Dec 10 06:55:46 h sshd[1]: Connection closed by 1.2.3.4 [preauth]",
                 "Dec 10 06:55:46 h sshd[1]: Failed password for root from not-an-ip port 1"]:
        assert parse_line(line, NOW) is None


ISO_FAIL = "2026-12-22T11:55:46.123456+05:00 DESKTOP sshd[1]: Failed password for invalid user fake from 127.0.0.1 port 40222 ssh2"


def test_parses_iso_timestamps_used_by_newer_ubuntu():
    r = parse_line(ISO_FAIL, NOW)
    assert (r["kind"], r["user"], r["ip"], r["host"]) == ("FAILED", "fake", "127.0.0.1", "DESKTOP")
    assert r["time"] == datetime(2026, 12, 22, 11, 55, 46)
    for stamp in ("2026-12-22T11:55:46Z", "2026-12-22T11:55:46+0500", "2026-12-22T11:55:46.5-03:30", "2026-12-22T11:55:46"):
        line = f"{stamp} h sshd[1]: Accepted publickey for bob from 1.2.3.4 port 22 ssh2"
        assert parse_line(line, NOW)["kind"] == "ACCEPTED", stamp


def test_bad_iso_date_is_ignored_not_a_crash():
    assert parse_line("2026-13-45T99:99:99+00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2", NOW) is None


def test_year_rollover():
    assert parse_line(FAIL, datetime(2027, 1, 2))["time"].year == 2026      # a December line read in January


# ---- tailer
def test_only_new_lines_on_first_run(tmp_path):
    f = tmp_path / "a.log"; f.write_text("old1\nold2\n")
    t = Tailer(str(f))
    assert t.read_new_lines() == []
    f.write_text("old1\nold2\nnew\n")
    assert t.read_new_lines() == ["new"]


def test_from_start_reads_everything(tmp_path):
    f = tmp_path / "a.log"; f.write_text("l1\nl2\n")
    assert Tailer(str(f), from_start=True).read_new_lines() == ["l1", "l2"]


def test_half_written_line_waits(tmp_path):
    f = tmp_path / "a.log"; f.write_text("")
    t = Tailer(str(f))
    with open(f, "a") as h: h.write("complete\npartial")
    assert t.read_new_lines() == ["complete"]
    assert t.read_new_lines() == []
    with open(f, "a") as h: h.write(" line\n")
    assert t.read_new_lines() == ["partial line"]


def test_truncated_file_restarts(tmp_path):
    f = tmp_path / "a.log"; f.write_text("a\nb\nc\n")
    t = Tailer(str(f), from_start=True); t.read_new_lines()
    f.write_text("x\n")                                   # file was emptied/rotated and is now shorter
    assert t.read_new_lines() == ["x"]


def test_missing_file_is_fine(tmp_path):
    t = Tailer(str(tmp_path / "nope.log"))
    assert t.read_new_lines() == []
    (tmp_path / "nope.log").write_text("hi\n")
    assert t.read_new_lines() == ["hi"]


def test_restart_resumes_without_repeats_or_gaps(tmp_path):
    f = tmp_path / "a.log"; f.write_text("1\n2\n")
    t = Tailer(str(f), from_start=True)
    assert t.read_new_lines() == ["1", "2"]; t.commit()
    with open(f, "a") as h: h.write("3\n")
    assert Tailer(str(f)).read_new_lines() == ["3"]       # a fresh process picks up where the last stopped


def test_uncommitted_lines_are_read_again(tmp_path):
    f = tmp_path / "a.log"; f.write_text("1\n2\n")
    t = Tailer(str(f), from_start=True); t.read_new_lines()   # no commit: delivery never confirmed
    assert Tailer(str(f), from_start=True).read_new_lines() == ["1", "2"]


# ---- aggregator
def test_failures_per_ip_are_combined():
    agg = Aggregator()
    for line in (FAIL, FAIL, INVALID):
        agg.add(parse_line(line, NOW))
    agg.add(parse_line(OK, NOW))
    ev = {e["event_type"]: e for e in agg.flush()}
    assert ev["LOGIN_FAILED"]["metadata"]["attempts"] == 3
    assert ev["LOGIN_FAILED"]["metadata"]["distinct_users"] == 2
    assert ev["LOGIN_FAILED"]["severity_hint"] == "LOW"
    assert ev["LOGIN_SUCCESS"]["source_ip"] == "119.137.62.142"
    assert agg.flush() == []                               # nothing is sent twice


def test_five_failures_are_high():
    agg = Aggregator()
    for _ in range(5): agg.add(parse_line(FAIL, NOW))
    assert agg.flush()[0]["severity_hint"] == "HIGH"


# ---- sender
class Resp:
    def __init__(self, code, text=""): self.status_code, self.text = code, text


def test_sends_everything_in_order():
    seen = []
    s = Sender("http://x", post=lambda url, json, headers, timeout: seen.append(json["n"]) or Resp(200))
    s.queue([{"n": i} for i in range(3)])
    assert s.send_pending() == 3 and seen == [0, 1, 2] and s.pending == []


def test_backend_down_keeps_events():
    def down(*a, **k): raise requests.exceptions.ConnectionError()
    s = Sender("http://x", post=down)
    s.queue([{"n": 1}, {"n": 2}])
    assert s.send_pending() == 0 and len(s.pending) == 2


def test_server_error_keeps_events_but_bad_event_is_dropped():
    s = Sender("http://x", post=lambda *a, **k: Resp(503))
    s.queue([{"n": 1}]); s.send_pending()
    assert len(s.pending) == 1
    s = Sender("http://x", post=lambda *a, **k: Resp(422, "bad"))
    s.queue([{"n": 1}]); s.send_pending()
    assert s.pending == []                                 # retrying a 422 would never succeed


def test_queue_is_bounded():
    s = Sender("http://x")
    s.queue([{"n": i} for i in range(MAX_PENDING + 50)])
    assert len(s.pending) == MAX_PENDING and s.pending[0]["n"] == 50


# ---- whole loop
def test_commit_only_after_delivery(tmp_path):
    f = tmp_path / "a.log"; f.write_text(FAIL + "\n")
    state = tmp_path / "state.json"
    down = lambda *a, **k: (_ for _ in ()).throw(requests.exceptions.ConnectionError())
    t, agg, s = Tailer(str(f), str(state), from_start=True), Aggregator(), Sender("http://x", post=down)
    run_once(t, agg, s)
    assert not state.exists() and len(s.pending) == 1      # backend down: position NOT saved
    s.post = lambda *a, **k: Resp(200)
    run_once(t, agg, s)
    assert state.exists() and s.pending == []              # delivered: position saved
