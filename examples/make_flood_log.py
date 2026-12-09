#!/usr/bin/env python3
"""Generate a demo access.log: normal traffic + one flooding IP,
one scanner IP and one brute-force IP — so you can see the shield work.

Usage:
    python3 examples/make_flood_log.py
    python3 shield.py --once --config examples/demo-config.json
"""

import random
import time
from datetime import datetime, timedelta, timezone

random.seed(42)

OUT = "examples/demo-access.log"
BASE = datetime(2026, 12, 9, 20, 0, 0, tzinfo=timezone.utc)


def fmt(ts, ip, method, path, status, size=1234):
    d = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'{ip} - - [{d}] "{method} {path} HTTP/1.1" {status} {size}\n')


def main():
    lines = []  # (ts, text) — sorted by real time at the end.

    def add(ts, ip, method, path, status, size=1234):
        lines.append((ts, fmt(ts, ip, method, path, status, size)))

    # 1. Normal traffic: 20 users, a few requests each.
    for i in range(20):
        ip = f"198.51.100.{i + 1}"
        for j in range(random.randint(2, 6)):
            ts = BASE + timedelta(seconds=random.randint(0, 600))
            add(ts, ip, "GET", "/index.html", 200)
    # 2. Flooder: 150 requests in 5 seconds.
    for i in range(150):
        ts = BASE + timedelta(seconds=10 + i * 0.03)
        add(ts, "203.0.113.77", "GET", "/api/data", 200)
    # 3. Scanner: 40 requests to random paths, all 404.
    for i in range(40):
        ts = BASE + timedelta(seconds=20 + i * 0.2)
        add(ts, "203.0.113.99", "GET", f"/wp-admin/{i}", 404)
    # 4. Brute force: 15 failed logins.
    for i in range(15):
        ts = BASE + timedelta(seconds=30 + i * 0.5)
        add(ts, "203.0.113.55", "POST", "/login", 401)
    lines.sort(key=lambda item: item[0])
    with open(OUT, "w") as f:
        f.writelines(text for _, text in lines)
    print(f"wrote {len(lines)} lines to {OUT}")
    print("flooder : 203.0.113.77 (150 req / 5s)")
    print("scanner : 203.0.113.99 (40 x 404)")
    print("brute   : 203.0.113.55 (15 x 401)")
    print("normal  : 198.51.100.1-20 (should NOT be blocked)")


if __name__ == "__main__":
    main()
