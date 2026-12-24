"""Watch mode API tests: validation, start, immediate tick with diff, stop and restoration."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from tests.support.fixture_server import (FIXTURE_DIR, FixtureSiteServer, OutOfScopeTrapServer,
                                          start_server, stop_server)
from tests.support.ui_helpers import UIClient, fixture_scan_payload


class WatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trap = OutOfScopeTrapServer()
        cls.trap_thread = start_server(cls.trap)
        cls.site = FixtureSiteServer(FIXTURE_DIR, "http://localhost:%d" % cls.trap.server_address[1])
        cls.site_thread = start_server(cls.site)
        cls.site_url = "http://127.0.0.1:%d/" % cls.site.server_address[1]

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.site, cls.site_thread)
        stop_server(cls.trap, cls.trap_thread)

    def setUp(self):
        self.state_tmp = tempfile.TemporaryDirectory(prefix="bs-watch-state-")
        self.addCleanup(self.state_tmp.cleanup)
        self.state_dir = Path(self.state_tmp.name) / "state"
        self.ui = UIClient(state_dir=self.state_dir)
        self.addCleanup(self.ui.close)

    def watch_config(self, **overrides):
        cfg = fixture_scan_payload(self.site.server_address[1], preset="quick",
                                   depth=0, max_pages=2, max_files=4)
        cfg.update(overrides)
        return cfg

    def test_watch_validation_rejects_bad_interval_and_config(self):
        cfg = self.watch_config()
        bad_payloads = [
            {"interval_seconds": 0, "config": cfg},
            {"interval_seconds": -5, "config": cfg},
            {"interval_seconds": 604801, "config": cfg},
            {"interval_seconds": "1", "config": cfg},
            {"interval_seconds": True, "config": cfg},
            {"interval_seconds": 1},
            {"interval_seconds": 1, "config": "not-an-object"},
            {"interval_seconds": 1, "config": self.watch_config(target="not a valid host!")},
            {"interval_seconds": 1, "config": self.watch_config(preset="extreme")},
        ]
        for payload in bad_payloads:
            s, _, _, raw = self.ui.json_request("POST", "/api/watch", payload)
            self.assertEqual(s, 422, (payload, raw))
        s, _, status, _ = self.ui.json_request("GET", "/api/watch")
        self.assertEqual(s, 200)
        self.assertFalse(status["enabled"])
        self.assertEqual(status["events"], [])
        # CSRF still enforced on watch control.
        s, _, _, _ = self.ui.json_request("POST", "/api/watch", {"interval_seconds": 5, "config": cfg}, csrf=False)
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("DELETE", "/api/watch", csrf=False)
        self.assertEqual(s, 403)

    def test_watch_start_tick_diff_stop_and_restore_saved_config(self):
        # Baseline deep run for the same domain so the first watch tick has a diff target.
        first_job, first_view = self.ui.run_scan(fixture_scan_payload(self.site.server_address[1]))
        self.assertEqual(first_job["status"], "done")
        baseline_id = first_view["run"]["id"]
        cfg = self.watch_config()
        s, _, started, raw = self.ui.json_request("POST", "/api/watch",
                                                  {"interval_seconds": 1, "config": cfg})
        self.assertEqual(s, 200, raw)
        self.assertTrue(started["enabled"])
        self.assertTrue(started["process_alive_only"])
        self.assertEqual(started["target"], cfg["target"])
        self.assertTrue(started["saved_config"]["watch"])
        self.assertEqual(started["interval_seconds"], 1)
        # Wait for the immediate tick (interval 1s) to complete a scan event.
        deadline = time.monotonic() + 12.0
        status = None
        event = None
        while time.monotonic() < deadline:
            s, _, status, raw = self.ui.json_request("GET", "/api/watch")
            self.assertEqual(s, 200, raw)
            if status["events"]:
                event = status["events"][-1]
                if event.get("status") in ("done", "failed", "canceled"):
                    break
            time.sleep(0.1)
        self.assertIsNotNone(event, "watch did not produce an event in time")
        self.assertEqual(event["status"], "done", event)
        self.assertTrue(event["run_id"])
        self.assertNotEqual(event["run_id"], baseline_id)
        self.assertIn("removed", event["diff_summary"])
        self.assertIn("finding", event["diff_summary"])
        self.assertTrue(status["enabled"])
        self.assertEqual(status["last_run_id"], event["run_id"])
        self.assertEqual(status["last_diff_summary"], event["diff_summary"])
        self.assertTrue(status["last_check"])
        self.assertTrue(status["next_run_at"])
        # The new watch run exists with watch metadata and diff block.
        s, _, view, raw = self.ui.json_request("GET", "/api/runs/" + event["run_id"])
        self.assertEqual(s, 200, raw)
        self.assertTrue(view["run"]["watch"])
        self.assertEqual(view["run"]["domain"], "127.0.0.1")
        self.assertTrue(view["diff"]["available"])
        self.assertTrue(view["diff"]["summary"])
        self.assertIn("removed", view["diff"]["summary"])
        s, _, runs, _ = self.ui.json_request("GET", "/api/runs")
        self.assertTrue(any(r["id"] == event["run_id"] and r["watch"] for r in runs["runs"]))
        s, _, state, _ = self.ui.json_request("GET", "/api/state")
        self.assertTrue(state["watch"]["enabled"])
        # Stop the loop via DELETE (state-changing, CSRF protected).
        s, _, stopped, raw = self.ui.json_request("DELETE", "/api/watch")
        self.assertEqual(s, 200, raw)
        self.assertFalse(stopped["enabled"])
        self.assertEqual(stopped["next_run_at"], "")
        self.assertTrue((self.ui.state.dir / "watch.json").is_file())
        saved = json.loads((self.ui.state.dir / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["config"]["target"], cfg["target"])
        self.assertEqual(saved["interval_seconds"], 1)
        self.assertIn("active only while", saved["note"])
        # A fresh UI process restores saved config for display, but does not auto-run.
        state_dir = self.ui.state.dir
        self.ui.close()
        self.ui = UIClient(state_dir=state_dir)
        self.addCleanup(self.ui.close)
        s, _, restored, _ = self.ui.json_request("GET", "/api/watch")
        self.assertEqual(s, 200)
        self.assertFalse(restored["enabled"])
        self.assertEqual(restored["saved_config"]["target"], cfg["target"])
        self.assertEqual(restored["saved_config"]["preset"], "quick")
        self.assertTrue(restored["process_alive_only"])
        self.assertEqual(restored["domain"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
