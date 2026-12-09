#!/usr/bin/env python3
"""Rootless Shield — a user-space anti-flood / anti-attack shield.

Why "rootless"? On hosts like Altare (proot containers), shared hosting or
locked-down containers you cannot use iptables, fail2ban or any kernel
firewall: there is no CAP_NET_ADMIN and no systemd. This shield works
entirely in user space instead:

  1. It tails your web access logs (nginx / Apache combined log format).
  2. It counts requests per IP in a sliding window and spots floods,
     vulnerability scanners (many 404s) and login brute force (many 401/403).
  3. It writes offending IPs to a blocklist file (blocklist.json).
  4. Your app checks that file on every request (see shield_middleware.py)
     and answers 429 to blocked IPs — no root, no firewall, no restart.

Blocks expire automatically. Whitelisted IPs are never blocked. Optional
Telegram alerts tell the admin when a block happens.

Stdlib only — no pip packages needed.

Usage:
  python3 shield.py [--config config.json] [--once] [--check IP]

  --once   scan the logs once from the start and exit (good for testing)
  --check  print whether an IP is currently blocked and exit
"""

import argparse
import json
import os
import re
import signal
import sys
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone

DEFAULT_CONFIG = {
    # Access logs to tail (nginx / Apache combined format).
    "logs": ["access.log"],
    # "combined" (nginx/Apache) or "simple" (first token = IP, a 3-digit
    # token later in the line = status).
    "log_format": "auto",
    # Sliding window for counting.
    "window_seconds": 10,
    # Flood: more than this many requests in one window -> block.
    "max_requests": 100,
    # Scanner: more than this many 404s in one window -> block.
    "max_404": 30,
    # Brute force: more than this many 401/403 in one window -> block.
    "max_auth_fail": 10,
    # How long a block lasts (seconds). 0 = never expires.
    "block_seconds": 600,
    # Never block these IPs (your own IP, health checks, ...).
    "whitelist": ["127.0.0.1", "::1"],
    # Where the blocklist is written (your app reads this file).
    "blocklist_path": "blocklist.json",
    # Optional Telegram alerts: {"bot_token": "...", "chat_id": "..."}.
    "telegram": {"bot_token": "", "chat_id": ""},
    # Minimum seconds between two alerts about the same IP.
    "alert_cooldown_seconds": 300,
}

# 1.2.3.4 - - [10/Dec/2026:12:00:00 +0000] "GET /x HTTP/1.1" 200 1234
COMBINED_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+\S+\s+\S+\s+"
    r"\[([^\]]+)\]\s+\"[^\"]*\"\s+(\d{3})\b"
)
SIMPLE_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\b.*?\s(\d{3})(?:\s|$)"
)


def parse_log_time(text):
    """Parse '[10/Dec/2026:12:00:00 +0000]' -> unix timestamp or None."""
    try:
        dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        return dt.timestamp()
    except (ValueError, TypeError):
        return None


def parse_line(line, fmt="auto"):
    """Return (ip, status, ts) or None if the line is not an access line."""
    m = COMBINED_RE.match(line)
    if m:
        ip, date_s, status = m.groups()
        ts = parse_log_time(date_s)
        return ip, int(status), ts if ts is not None else time.time()
    if fmt in ("auto", "simple"):
        m = SIMPLE_RE.match(line)
        if m:
            return m.group(1), int(m.group(2)), time.time()
    return None


def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    tg = dict(DEFAULT_CONFIG["telegram"])
    try:
        with open(path) as f:
            user = json.load(f)
    except OSError:
        print(f"shield: no {path}, using defaults", flush=True)
        return cfg
    except ValueError as e:
        print(f"shield: bad {path} ({e}), using defaults", flush=True)
        return cfg
    if isinstance(user, dict):
        cfg.update({k: v for k, v in user.items() if k != "telegram"})
        if isinstance(user.get("telegram"), dict):
            tg.update(user["telegram"])
    cfg["telegram"] = tg
    return cfg


def load_blocklist(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_blocklist(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


class Detector:
    """Sliding-window counters per IP. Pure logic — easy to unit test."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.window = cfg["window_seconds"]
        self.hits = {}  # ip -> {"req": deque, "nf": deque, "auth": deque}
        self.whitelist = set(cfg.get("whitelist") or [])

    def _bucket(self, ip):
        b = self.hits.get(ip)
        if b is None:
            b = {"req": deque(), "nf": deque(), "auth": deque()}
            self.hits[ip] = b
        return b

    def _prune(self, bucket, now):
        cut = now - self.window
        for key in ("req", "nf", "auth"):
            dq = bucket[key]
            while dq and dq[0] < cut:
                dq.popleft()

    def observe(self, ip, status, ts):
        """Feed one request. Returns a block reason or None."""
        if ip in self.whitelist:
            return None
        now = ts if ts is not None else time.time()
        b = self._bucket(ip)
        self._prune(b, now)
        b["req"].append(now)
        if status == 404:
            b["nf"].append(now)
        if status in (401, 403):
            b["auth"].append(now)
        if len(b["req"]) > self.cfg["max_requests"]:
            return (f"flood: {len(b['req'])} requests in "
                    f"{self.window}s")
        if len(b["nf"]) > self.cfg["max_404"]:
            return f"scanner: {len(b['nf'])} x 404 in {self.window}s"
        if len(b["auth"]) > self.cfg["max_auth_fail"]:
            return (f"brute force: {len(b['auth'])} x 401/403 in "
                    f"{self.window}s")
        return None


class Shield:
    def __init__(self, cfg):
        self.cfg = cfg
        self.detector = Detector(cfg)
        self.blocklist = load_blocklist(cfg["blocklist_path"])
        self.last_alert = {}  # ip -> ts
        self.changed = False
        self.stop = False

    def prune_expired(self):
        now = time.time()
        expired = [ip for ip, e in self.blocklist.items()
                   if self.cfg["block_seconds"]
                   and e.get("until", 0) <= now]
        for ip in expired:
            del self.blocklist[ip]
            print(f"shield: unblocked {ip} (expired)", flush=True)
            self.changed = True

    def block(self, ip, reason):
        now = time.time()
        dur = self.cfg["block_seconds"]
        ent = self.blocklist.get(ip)
        if ent and ent.get("until", 0) > now:
            return  # already blocked
        self.blocklist[ip] = {
            "until": now + dur if dur else 0,
            "reason": reason,
            "first_seen": now,
        }
        self.changed = True
        print(f"shield: BLOCKED {ip} — {reason}", flush=True)
        self.alert(ip, reason)

    def alert(self, ip, reason):
        tg = self.cfg.get("telegram") or {}
        token = tg.get("bot_token") or ""
        chat_id = tg.get("chat_id") or ""
        if not token or not chat_id:
            return
        now = time.time()
        if now - self.last_alert.get(ip, 0) < self.cfg[
                "alert_cooldown_seconds"]:
            return
        self.last_alert[ip] = now
        text = (f"🛡 Shield blocked {ip}\n"
                f"Reason: {reason}\n"
                f"Blocklist: {self.cfg['blocklist_path']}")
        try:
            data = json.dumps(
                {"chat_id": chat_id, "text": text}).encode()
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendMessage",
                data=data, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=15)
        except Exception as e:
            print(f"shield: telegram alert failed: {e}", flush=True)

    def feed(self, ip, status, ts):
        reason = self.detector.observe(ip, status, ts)
        if reason:
            self.block(ip, reason)

    def flush(self):
        self.prune_expired()
        if self.changed:
            save_blocklist(self.cfg["blocklist_path"], self.blocklist)
            self.changed = False

    def handle_line(self, line):
        parsed = parse_line(line, self.cfg.get("log_format", "auto"))
        if parsed:
            self.feed(*parsed)

    def tail_file(self, path, once=False):
        """Tail one log file until stopped (or once through, if once)."""
        try:
            f = open(path, errors="replace")
        except OSError as e:
            print(f"shield: cannot open {path}: {e}", flush=True)
            return
        if not once:
            f.seek(0, os.SEEK_END)  # live mode: only new lines
        inode = os.fstat(f.fileno()).st_ino
        while not self.stop:
            line = f.readline()
            if line:
                self.handle_line(line)
                self.flush()
                continue
            if once:
                break
            try:
                st = os.stat(path)
                if st.st_ino != inode or st.st_size < f.tell():
                    print(f"shield: {path} rotated, reopening",
                          flush=True)
                    f.close()
                    return self.tail_file(path, once=False)
            except OSError:
                pass
            time.sleep(0.5)
        f.close()

    def run(self, once=False):
        for path in self.cfg["logs"]:
            if not os.path.exists(path):
                print(f"shield: log not found (skipped): {path}",
                      flush=True)
        if once:
            for path in self.cfg["logs"]:
                if os.path.exists(path):
                    self.tail_file(path, once=True)
            self.flush()
            print(f"shield: once-scan done, "
                  f"{len(self.blocklist)} IPs in blocklist", flush=True)
            return
        print("shield: running (Ctrl+C to stop)", flush=True)
        while not self.stop:
            for path in self.cfg["logs"]:
                if os.path.exists(path):
                    self.tail_file(path, once=False)
                    if self.stop:
                        break
            if not self.stop:
                time.sleep(1)
        self.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Rootless Shield")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--once", action="store_true",
                    help="scan logs once and exit")
    ap.add_argument("--check", metavar="IP",
                    help="print whether an IP is blocked and exit")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)

    if args.check:
        bl = load_blocklist(cfg["blocklist_path"])
        ent = bl.get(args.check)
        if ent and (not cfg["block_seconds"]
                    or ent.get("until", 0) > time.time()):
            print(f"{args.check} is BLOCKED: {ent.get('reason')}")
            return 0
        print(f"{args.check} is not blocked")
        return 0

    shield = Shield(cfg)

    def _stop(sig, frame):
        shield.stop = True
        print("shield: stopping…", flush=True)

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    shield.run(once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
