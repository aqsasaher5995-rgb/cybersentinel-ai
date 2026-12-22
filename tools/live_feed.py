"""SIMULATED live feed for testing the agent on a laptop.

Appends lines from a real recorded SSH log to a file, a few per second, the way sshd would.
These are real log lines, but the stream is a replay: nothing is attacking this machine.

    python tools/live_feed.py data/OpenSSH_2k.log live.log --rate 5
"""
import argparse
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source")
    ap.add_argument("target")
    ap.add_argument("--rate", type=float, default=5, help="lines per second")
    ap.add_argument("--limit", type=int, default=0, help="stop after this many lines (0 = all)")
    a = ap.parse_args()
    with open(a.source, errors="replace") as src, open(a.target, "a", encoding="utf-8", newline="\n") as out:
        for n, line in enumerate(src, 1):
            out.write(line.rstrip("\r\n") + "\n")
            out.flush()
            if a.limit and n >= a.limit:
                break
            time.sleep(1 / a.rate)
    print(f"wrote {n} lines to {a.target}")


if __name__ == "__main__":
    main()
