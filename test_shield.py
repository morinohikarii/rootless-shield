#!/usr/bin/env python3
"""Unit tests for Rootless Shield. Stdlib only.

Run:  python3 test_shield.py
"""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shield
from shield import Detector, Shield, parse_line
import shield_middleware


def cfg(**over):
    base = dict(shield.DEFAULT_CONFIG)
    base.update(over)
    return base


class TestParseLine(unittest.TestCase):
    def test_combined(self):
        line = ('203.0.113.5 - - [09/Dec/2026:20:00:01 +0000] '
                '"GET /x HTTP/1.1" 200 1234')
        ip, status, ts = parse_line(line)
        self.assertEqual(ip, "203.0.113.5")
        self.assertEqual(status, 200)
        self.assertAlmostEqual(ts, 1796846401, delta=2)

    def test_combined_404(self):
        line = ('203.0.113.5 - - [09/Dec/2026:20:00:01 +0000] '
                '"GET /nope HTTP/1.1" 404 512')
        self.assertEqual(parse_line(line)[1], 404)

    def test_garbage(self):
        self.assertIsNone(parse_line("hello world"))
        self.assertIsNone(parse_line(""))

    def test_ipv6(self):
        line = ('2001:db8::1 - - [09/Dec/2026:20:00:01 +0000] '
                '"GET /x HTTP/1.1" 200 1')
        self.assertEqual(parse_line(line)[0], "2001:db8::1")


class TestDetector(unittest.TestCase):
    def test_flood_triggers(self):
        d = Detector(cfg(max_requests=5, window_seconds=10))
        reason = None
        for _ in range(6):
            reason = d.observe("1.1.1.1", 200, 1000.0)
        self.assertIsNotNone(reason)
        self.assertIn("flood", reason)

    def test_under_threshold_ok(self):
        d = Detector(cfg(max_requests=5, window_seconds=10))
        for _ in range(5):
            self.assertIsNone(d.observe("1.1.1.1", 200, 1000.0))

    def test_window_slides(self):
        d = Detector(cfg(max_requests=5, window_seconds=10))
        for _ in range(5):
            self.assertIsNone(d.observe("1.1.1.1", 200, 1000.0))
        # 20s later the old requests are outside the window.
        self.assertIsNone(d.observe("1.1.1.1", 200, 1020.0))

    def test_scanner_404(self):
        d = Detector(cfg(max_404=3, window_seconds=10))
        reason = None
        for _ in range(4):
            reason = d.observe("2.2.2.2", 404, 1000.0)
        self.assertIsNotNone(reason)
        self.assertIn("scanner", reason)

    def test_brute_force(self):
        d = Detector(cfg(max_auth_fail=3, window_seconds=10))
        reason = None
        for _ in range(4):
            reason = d.observe("3.3.3.3", 401, 1000.0)
        self.assertIsNotNone(reason)
        self.assertIn("brute force", reason)

    def test_mixed_statuses_do_not_trigger(self):
        # 404s alone should not trip the flood rule if under max_requests.
        d = Detector(cfg(max_requests=100, max_404=30, window_seconds=10))
        for _ in range(10):
            self.assertIsNone(d.observe("4.4.4.4", 404, 1000.0))

    def test_whitelist_never_blocked(self):
        d = Detector(cfg(max_requests=1, whitelist=["9.9.9.9"]))
        for _ in range(50):
            self.assertIsNone(d.observe("9.9.9.9", 200, 1000.0))

    def test_ips_are_independent(self):
        d = Detector(cfg(max_requests=5, window_seconds=10))
        for _ in range(5):
            d.observe("5.5.5.5", 200, 1000.0)
        self.assertIsNone(d.observe("6.6.6.6", 200, 1000.0))


class TestShieldBlocklist(unittest.TestCase):
    def test_block_and_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "blocklist.json")
            s = Shield(cfg(blocklist_path=path, block_seconds=600,
                           max_requests=2, window_seconds=10))
            s.alert = lambda ip, reason: None  # no telegram in tests
            for _ in range(3):
                s.feed("7.7.7.7", 200, time.time())
            self.assertIn("7.7.7.7", s.blocklist)
            s.flush()
            with open(path) as f:
                saved = json.load(f)
            self.assertIn("7.7.7.7", saved)
            # Expired block is pruned on flush.
            s.blocklist["7.7.7.7"]["until"] = time.time() - 1
            s.flush()
            self.assertNotIn("7.7.7.7", s.blocklist)

    def test_middleware_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "blocklist.json")
            with open(path, "w") as f:
                json.dump({"8.8.8.8": {"until": time.time() + 600,
                                       "reason": "flood"}}, f)
            self.assertTrue(shield_middleware.is_blocked("8.8.8.8", path))
            self.assertFalse(shield_middleware.is_blocked("1.1.1.1", path))
            with open(path, "w") as f:
                json.dump({"8.8.8.8": {"until": time.time() - 1,
                                       "reason": "flood"}}, f)
            # mtime changed -> cache refreshes -> expired = not blocked
            os.utime(path, (time.time() + 1, time.time() + 1))
            self.assertFalse(shield_middleware.is_blocked("8.8.8.8", path))


class TestOnceScan(unittest.TestCase):
    def test_demo_log(self):
        # The demo log must block exactly the 3 attackers, never normals.
        with tempfile.TemporaryDirectory() as td:
            import subprocess
            out = subprocess.run(
                [sys.executable, "examples/make_flood_log.py"],
                cwd=os.path.dirname(os.path.abspath(__file__)),
                capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            base = os.path.dirname(os.path.abspath(__file__))
            cfg_path = os.path.join(base, "examples", "demo-config.json")
            bl_path = os.path.join(base, "examples", "demo-blocklist.json")
            if os.path.exists(bl_path):
                os.remove(bl_path)
            out = subprocess.run(
                [sys.executable, "shield.py", "--once",
                 "--config", cfg_path],
                cwd=base, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            with open(bl_path) as f:
                bl = json.load(f)
            self.assertEqual(set(bl), {"203.0.113.77", "203.0.113.99",
                                       "203.0.113.55"})
            self.assertIn("flood", bl["203.0.113.77"]["reason"])
            self.assertIn("scanner", bl["203.0.113.99"]["reason"])
            self.assertIn("brute force", bl["203.0.113.55"]["reason"])
            os.remove(bl_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
