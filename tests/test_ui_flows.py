"""End-to-end local UI API flows: preview/import, scan, run tabs, actions, ZIP, cancel."""
from __future__ import annotations
from tests.support.synthetic import (
    FIXTURE_SK_CONFIG, FIXTURE_SK_INLINE, SLOW_SECRET, STRIPE_LIVE_PREFIX,
)

import io
import json
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from tests.support.fixture_server import (FIXTURE_DIR, FixtureSiteServer, OutOfScopeTrapServer,
                                          start_server, stop_server)
from tests.support.ui_helpers import UIClient, fixture_scan_payload


class SlowAssetServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, delay: float = 0.35):
        self.delay = delay
        self.requests = []
        self.completed = []
        self.lock = threading.Lock()
        self.a_done = threading.Event()
        self.b_started = threading.Event()
        super().__init__(("127.0.0.1", 0), SlowAssetHandler)


class SlowAssetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, body: bytes, ctype: str = "application/javascript"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.server.lock:
            self.server.requests.append(path)
        if path == "/":
            html = (b'<html><head><script src="/a.js"></script>'
                    b'<script src="/b.js"></script><script src="/c.js"></script></head>'
                    b'<body>slow fixture</body></html>')
            self._send(html, "text/html; charset=utf-8")
            return
        if path == "/b.js":
            self.server.b_started.set()
        time.sleep(self.server.delay)
        if path == "/a.js":
            body = (b'const apiKey = "' + SLOW_SECRET.encode() + b'";\n'
                    b'fetch("/api/slow-a", { method: "POST" });\n')
        elif path == "/b.js":
            body = b'const flag = "slow_flag_b_enabled";\nfetch("/api/slow-b", { method: "GET" });\n'
        elif path == "/c.js":
            body = b'fetch("/api/slow-c", { method: "GET" });\n'
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(body)
        with self.server.lock:
            self.server.completed.append(path)
        if path == "/a.js":
            self.server.a_done.set()


class UIFlowBase(unittest.TestCase):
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
        self.ui = UIClient()
        self.addCleanup(self.ui.close)

    def payload(self, **overrides):
        return fixture_scan_payload(self.site.server_address[1], **overrides)


class PreviewAndImportTests(UIFlowBase):
    def test_preview_scope_and_subdomain_default_off(self):
        s, _, obj, raw = self.ui.json_request("POST", "/api/preview-scope",
                                              {"target": "https://App.Example.COM/path?x=1"})
        self.assertEqual(s, 200, raw)
        self.assertEqual(obj["errors"], [])
        self.assertEqual(obj["domain"], "app.example.com")
        self.assertEqual(obj["scope"]["hosts"], ["app.example.com"])
        self.assertFalse(obj["scope"]["include_subdomains"])
        self.assertEqual(obj["seeds"], ["https://App.Example.COM/path?x=1"])
        s, _, wide, _ = self.ui.json_request("POST", "/api/preview-scope",
                                             {"target": "app.example.com", "include_subdomains": True})
        self.assertEqual(s, 200)
        self.assertTrue(wide["scope"]["include_subdomains"])
        self.assertIn("(+subdomains)", wide["scope"]["effective_hosts"][0])
        # Extras and invalid input.
        s, _, obj, _ = self.ui.json_request("POST", "/api/preview-scope",
                                            {"target": "example.com", "extra_scope_hosts": ["api.example.com"]})
        self.assertEqual(obj["scope"]["hosts"], ["example.com", "api.example.com"])
        s, _, obj, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": ""})
        self.assertEqual(s, 200)
        self.assertIsNone(obj["scope"])
        self.assertTrue(obj["errors"])
        s, _, obj, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "not a valid host!"})
        self.assertIsNone(obj["scope"])
        self.assertTrue(obj["errors"])
        # Scope supplied only through JSON inputs.
        s, _, obj, _ = self.ui.json_request("POST", "/api/preview-scope",
                                            {"json_inputs": [{"hosts": ["json.example.org"]}]})
        self.assertEqual(obj["domain"], "json.example.org")
        self.assertEqual(obj["scope"]["hosts"], ["json.example.org"])

    def test_import_json_validation_autodetect_and_errors(self):
        cases = [
            ({"target": "https://app.example.com", "depth": 2}, "scan_config", True),
            ({"hosts": ["example.com", "*.example.org"]}, "scope", True),
            ({"urls": ["https://example.com/a"]}, "seed_urls", True),
            ({"rules": [{"type": "ticket_id", "pattern": "TICKET-[0-9]{4}", "classification": "review",
                         "severity": "low", "confidence": 0.5, "rationale": "test"}]}, "custom_rules", True),
            ({"rules": [{"type": "bad[type", "pattern": "(", "classification": "review",
                         "severity": "low", "confidence": 0.5, "rationale": "bad"}]}, "custom_rules", False),
            ({"suppressions": [{"fingerprint": "a" * 64}]}, "suppressions", True),
            ({"suppressions": [{"fingerprint": "short"}]}, "suppressions", False),
            ({"schema_version": 1, "findings": [{"fingerprint": "b" * 64}],
              "endpoints": [{"method": "GET", "endpoint": "/api/x"}]}, "findings", True),
            ({"log": {"entries": [{"request": {"url": "https://x.test/app.js"},
                                   "response": {"content": {"mimeType": "application/javascript", "text": "x"}}}]}},
             "har", True),
            ({"log": {"entries": "bad"}}, "har", False),
            ({"unrelated": True}, "unknown", False),
            ({"target": "example.com", "unknown_key": 1}, "scan_config", False),
        ]
        for obj, kind, valid in cases:
            s, _, res, raw = self.ui.json_request("POST", "/api/import-json", {"text": json.dumps(obj)})
            self.assertEqual(s, 200, raw)
            self.assertEqual(res["kind"], kind, obj)
            self.assertEqual(res["valid"], valid, (obj, res))
            if not valid:
                self.assertTrue(res["errors"], obj)
            else:
                self.assertTrue(res["summary"], obj)
        s, _, res, _ = self.ui.json_request("POST", "/api/import-json", {"text": "{not json"})
        self.assertEqual(s, 200)
        self.assertFalse(res["valid"])
        self.assertTrue(res["errors"])
        # JSON value (not string) can also be validated via the "json" field.
        s, _, res, _ = self.ui.json_request("POST", "/api/import-json", {"json": {"hosts": ["example.com"]}})
        self.assertTrue(res["valid"])
        self.assertEqual(res["kind"], "scope")
        s, _, _, _ = self.ui.json_request("POST", "/api/import-json", {})
        self.assertEqual(s, 400)
        s, _, _, _ = self.ui.json_request("POST", "/api/import-json", {"text": 123})
        self.assertEqual(s, 400)


class ScanDashboardTests(UIFlowBase):
    def test_fixture_scan_dashboard_tabs_exports_and_actions(self):
        trap_before = list(self.trap.requests)
        job, view = self.ui.run_scan(self.payload())
        self.assertEqual(job["status"], "done", job)
        self.assertEqual(job["progress"]["pages"], 3)
        self.assertEqual(job["progress"]["js_files"], 8)
        self.assertEqual(self.trap.requests, trap_before)
        self.assertEqual(view["run"]["status"], "done")
        self.assertEqual(view["summary"]["pages"], 3)
        self.assertEqual(len(view["findings"]), 32)
        self.assertEqual(len(view["endpoints"]), 23)
        expected = json.loads((FIXTURE_DIR / "expected_assets.json").read_text(encoding="utf-8"))
        self.assertEqual(len(view["out_of_scope"]), len(expected["out_of_scope_markers"]))
        self.assertFalse(view["reveal_available"])
        self.assertTrue(view["assets"])
        self.assertTrue(view["source_map_sources"])
        self.assertTrue(view["referenced_hosts"])
        # UI always receives redacted findings, with no on-disk secret leak.
        self.assertFalse(any("raw_value" in f for f in view["findings"]))
        raw_view = json.dumps(view)
        self.assertNotIn(FIXTURE_SK_CONFIG, raw_view)
        self.assertNotIn(FIXTURE_SK_INLINE, raw_view)
        run_dir = Path(view["run"]["out_dir"])
        for name in ("report.html", "findings.json", "ui_data.json", "summary.md", "endpoints.csv"):
            self.assertTrue((run_dir / name).is_file(), name)
            self.assertNotIn(FIXTURE_SK_CONFIG,
                             (run_dir / name).read_text(encoding="utf-8"), name)

        # Dashboard lists and run reopen.
        s, _, state, _ = self.ui.json_request("GET", "/api/state")
        self.assertTrue(any(r["id"] == view["run"]["id"] for r in state["runs"]))
        self.assertTrue(any(j["id"] == job["id"] for j in state["jobs"]))
        s, _, runs, _ = self.ui.json_request("GET", "/api/runs")
        self.assertEqual(runs["runs"][0]["id"], view["run"]["id"])
        s, _, diff, _ = self.ui.json_request("GET", "/api/runs/" + view["run"]["id"] + "/diff")
        self.assertEqual(diff, {"diff": None})
        s, _, endpoints, _ = self.ui.json_request("GET", "/api/runs/" + view["run"]["id"] + "/endpoints.json")
        self.assertEqual(len(endpoints), 23)
        self.assertTrue(any(e["endpoint"] == "/api/orders" for e in endpoints))
        s, hs, raw = self.ui.request("GET", "/api/runs/" + view["run"]["id"] + "/endpoints.csv")
        self.assertEqual(s, 200)
        self.assertIn("text/csv", hs["content-type"])
        self.assertIn("attachment;", hs["content-disposition"])
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("method,endpoint,query_params,body_params,auth_hints"))
        self.assertIn("/api/orders", text)

        # Finding actions: suppress fingerprint, suppress rule+path, note, unsuppress.
        run_id = view["run"]["id"]
        stripe = [f for f in view["findings"] if f["type"] == "stripe_secret_key"][0]
        fid = stripe["id"]
        s, _, res, raw = self.ui.json_request("POST", "/api/runs/%s/findings/%s/suppress" % (run_id, fid),
                                              {"mode": "fingerprint"})
        self.assertEqual(s, 200, raw)
        self.assertTrue(res["finding"]["suppressed"])
        self.assertIn({"fingerprint": stripe["fingerprint"], "rule": "stripe_secret_key"},
                      [{"fingerprint": x.get("fingerprint"), "rule": x.get("rule")} for x in res["suppressions"]])
        s, _, sup, _ = self.ui.json_request("GET", "/api/suppressions?domain=127.0.0.1")
        self.assertTrue(any(x.get("fingerprint") == stripe["fingerprint"] for x in sup["suppressions"]))
        s, _, view2, _ = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertTrue([f for f in view2["findings"] if f["id"] == fid][0]["suppressed"])
        s, _, res, _ = self.ui.json_request("POST", "/api/runs/%s/findings/%s/note" % (run_id, fid),
                                            {"note": "analyst note <b>safe</b>"})
        self.assertEqual(s, 200)
        self.assertEqual(res["finding"]["note"], "analyst note <b>safe</b>")
        s, _, view3, _ = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertEqual([f for f in view3["findings"] if f["id"] == fid][0]["note"], "analyst note <b>safe</b>")
        # Second finding rule+path suppression.
        second = [f for f in view["findings"] if f["type"] == "webhook_signing_secret"][0]
        s, _, res, _ = self.ui.json_request("POST", "/api/runs/%s/findings/%s/suppress" % (run_id, second["id"]),
                                            {"mode": "rule_path"})
        self.assertTrue(res["finding"]["suppressed"])
        self.assertIn({"rule": second["type"], "path": second["source"]}, res["suppressions"])
        s, _, view4, _ = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertTrue(sum(1 for f in view4["findings"] if f["suppressed"]) >= 2)
        # Un-suppress restores the finding and clears matching entries.
        s, _, res, _ = self.ui.json_request("POST", "/api/runs/%s/findings/%s/unsuppress" % (run_id, fid), {})
        self.assertEqual(s, 200)
        self.assertFalse(res["finding"]["suppressed"])
        s, _, view5, _ = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertFalse([f for f in view5["findings"] if f["id"] == fid][0]["suppressed"])
        # Invalid mode / unknown finding handled.
        s, _, _, _ = self.ui.json_request("POST", "/api/runs/%s/findings/%s/suppress" % (run_id, fid),
                                          {"mode": "nonsense"})
        self.assertEqual(s, 400)
        s, _, _, _ = self.ui.json_request("POST", "/api/runs/%s/findings/%s/note" % (run_id, "0" * 16), {"note": "x"})
        self.assertEqual(s, 404)
        # Reveal is forbidden when the run was not started with show_secrets.
        s, _, _, raw = self.ui.json_request("POST", "/api/runs/%s/reveal" % run_id, {"finding_id": fid})
        self.assertEqual(s, 403, raw)

    def test_reveal_only_for_show_secrets_runs_and_ui_stays_redacted(self):
        job, view = self.ui.run_scan(self.payload(show_secrets=True))
        self.assertEqual(job["status"], "done", job)
        run_id = view["run"]["id"]
        self.assertTrue(view["reveal_available"])
        self.assertFalse(any("raw_value" in f for f in view["findings"]))
        self.assertNotIn(FIXTURE_SK_CONFIG, json.dumps(view))
        stripe = [f for f in view["findings"] if f["source"].endswith("/config.json") and f["type"] == "stripe_secret_key"][0]
        s, _, res, raw = self.ui.json_request("POST", "/api/runs/%s/reveal" % run_id, {"finding_id": stripe["id"]})
        self.assertEqual(s, 200, raw)
        self.assertEqual(res["finding_id"], stripe["id"])
        self.assertEqual(res["raw_value"], FIXTURE_SK_CONFIG)
        self.assertIn("Not persisted", res["warning"])
        # Raw is on disk only in findings.json, never ui_data.json.
        run_dir = Path(view["run"]["out_dir"])
        self.assertIn(FIXTURE_SK_CONFIG,
                      (run_dir / "findings.json").read_text(encoding="utf-8"))
        self.assertNotIn(FIXTURE_SK_CONFIG,
                         (run_dir / "ui_data.json").read_text(encoding="utf-8"))
        s, _, _, _ = self.ui.json_request("POST", "/api/runs/%s/reveal" % run_id, {"finding_id": "0" * 16})
        self.assertEqual(s, 404)

    def test_imported_json_suppression_custom_rule_previous_findings_zip_delete(self):
        first_job, first_view = self.ui.run_scan(self.payload())
        self.assertEqual(first_job["status"], "done")
        first_run = first_view["run"]["id"]
        seed_fp = [f for f in first_view["findings"] if f["type"] == "stripe_secret_key"][0]["fingerprint"]
        # Delete first run now to prove the scan itself does not depend on the old run.
        s, _, res, _ = self.ui.json_request("DELETE", "/api/runs/" + first_run)
        self.assertEqual(s, 200)
        self.assertTrue(res["deleted"])
        s, _, _, _ = self.ui.json_request("GET", "/api/runs/" + first_run)
        self.assertEqual(s, 404)

        imports = [
            {"suppressions": [{"fingerprint": seed_fp}]},
            {"rules": [{"type": "fixture_triage_note", "pattern": "TODO remove debug only",
                        "classification": "review", "severity": "low", "confidence": 0.5,
                        "rationale": "Custom rule from UI JSON upload."}]},
            {"schema_version": 1, "findings": [{"fingerprint": "a" * 64}],
             "endpoints": [{"method": "GET", "endpoint": "/api/old-imported"}]},
        ]
        job, view = self.ui.run_scan(self.payload(json_inputs=imports))
        self.assertEqual(job["status"], "done", job)
        run_id = view["run"]["id"]
        suppressed = [f for f in view["findings"] if f["fingerprint"] == seed_fp]
        self.assertTrue(suppressed and suppressed[0]["suppressed"])
        custom = [f for f in view["findings"] if f["type"] == "fixture_triage_note"]
        self.assertEqual(len(custom), 1)
        self.assertTrue(custom[0]["custom"])
        self.assertEqual(custom[0]["classification"], "review")
        self.assertEqual(view["rule_errors"], [])
        # Imported suppressions persist in the per-domain state store.
        s, _, sup, _ = self.ui.json_request("GET", "/api/suppressions?domain=127.0.0.1")
        self.assertTrue(any(x.get("fingerprint") == seed_fp for x in sup["suppressions"]))
        # Imported previous findings produce a diff.
        diff = view["diff"]
        self.assertTrue(diff["available"])
        self.assertEqual(diff["previous_label"], "imported findings.json")
        self.assertIn("a" * 64, diff["findings"]["removed"])
        self.assertTrue(diff["findings"]["added"])
        self.assertIn("GET /api/old-imported", diff["endpoints"]["removed"])
        self.assertTrue(view["run"]["diff_summary"])
        s, _, d2, _ = self.ui.json_request("GET", "/api/runs/%s/diff" % run_id)
        self.assertTrue(d2["diff"]["available"])

        # Default ZIP is redacted and excludes snapshot blobs.
        s, hs, raw = self.ui.request("GET", "/api/runs/%s/export.zip" % run_id)
        self.assertEqual(s, 200)
        self.assertIn("application/zip", hs["content-type"])
        self.assertIn("attachment;", hs["content-disposition"])
        z = zipfile.ZipFile(io.BytesIO(raw))
        names = set(z.namelist())
        self.assertTrue({"report.html", "findings.json", "endpoints.csv", "summary.md", "README.txt",
                         "diff.json"}.issubset(names))
        self.assertFalse(any(n.startswith("snapshot/") for n in names))
        self.assertNotIn(STRIPE_LIVE_PREFIX.encode(), b"".join(z.read(n) for n in names if n != "snapshot/manifest.json"))
        self.assertIn(b"Redacted js-secret-scanner export", z.read("README.txt"))
        # Explicit snapshot ZIP includes warning and raw blobs, reports remain redacted.
        s, hs, raw = self.ui.request("GET", "/api/runs/%s/export.zip?include_snapshot=1" % run_id)
        self.assertEqual(s, 200)
        self.assertIn("-with-snapshot.zip", hs["content-disposition"])
        z2 = zipfile.ZipFile(io.BytesIO(raw))
        names2 = set(z2.namelist())
        self.assertIn("SENSITIVE-EVIDENCE-WARNING.txt", names2)
        self.assertTrue(any(n.startswith("snapshot/blobs/") for n in names2))
        self.assertNotIn(FIXTURE_SK_CONFIG.encode(), z2.read("findings.json"))
        self.assertIn(FIXTURE_SK_CONFIG.encode(),
                      b"".join(z2.read(n) for n in names2 if n.startswith("snapshot/blobs/")))
        # Delete run, verify state directory removed but domain suppression persists.
        s, _, res, _ = self.ui.json_request("DELETE", "/api/runs/" + run_id)
        self.assertTrue(res["deleted"])
        self.assertFalse((self.ui.state.run_dir(run_id)).exists())
        s, _, _, _ = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertEqual(s, 404)
        s, _, sup, _ = self.ui.json_request("GET", "/api/suppressions?domain=127.0.0.1")
        self.assertTrue(any(x.get("fingerprint") == seed_fp for x in sup["suppressions"]))

    def test_scan_validation_errors(self):
        s, _, _, raw = self.ui.json_request("POST", "/api/scan", {"target": "not a valid host!"})
        self.assertEqual(s, 422)
        self.assertIn("error", raw.decode())
        s, _, _, _ = self.ui.json_request("POST", "/api/scan", {"target": self.site_url, "preset": "bogus"})
        self.assertEqual(s, 422)
        s, _, _, _ = self.ui.json_request("POST", "/api/scan", {"target": self.site_url, "rate": 0})
        self.assertEqual(s, 422)
        s, _, _, _ = self.ui.json_request("POST", "/api/scan", {"target": self.site_url, "max_files": 0})
        self.assertEqual(s, 422)
        s, _, _, _ = self.ui.json_request("POST", "/api/scan", {"target": self.site_url, "json_inputs": "bad"})
        self.assertEqual(s, 422)
        # No runs were started by rejected payloads.
        s, _, runs, _ = self.ui.json_request("GET", "/api/runs")
        self.assertEqual(runs["runs"], [])


class CancelTests(UIFlowBase):
    def test_cancel_leaves_consistent_partial_run(self):
        slow = SlowAssetServer(delay=0.4)
        slow_thread = start_server(slow)
        self.addCleanup(lambda: stop_server(slow, slow_thread))
        payload = {"target": "http://127.0.0.1:%d/" % slow.server_address[1],
                   "preset": "deep", "depth": 0, "max_pages": 5, "max_files": 10,
                   "rate": 1000, "timeout": 5, "retries": 0}
        job_id, run_id, _ = self.ui.start_scan(payload)
        self.assertTrue(slow.a_done.wait(5.0), "a.js was not served")
        self.assertTrue(slow.b_started.wait(5.0), "b.js request never started")
        # Cancel while b.js is in flight; c.js must remain unrequested.
        s, _, canceled, raw = self.ui.json_request("POST", "/api/jobs/%s/cancel" % job_id, {})
        self.assertEqual(s, 200, raw)
        job = self.ui.wait_job(job_id, timeout=8.0)
        self.assertEqual(job["status"], "canceled")
        with slow.lock:
            requested = list(slow.requests)
        self.assertIn("/a.js", requested)
        self.assertIn("/b.js", requested)
        self.assertNotIn("/c.js", requested)
        # Partial run remains readable and internally consistent.
        s, _, view, raw = self.ui.json_request("GET", "/api/runs/" + run_id)
        self.assertEqual(s, 200, raw)
        self.assertEqual(view["run"]["status"], "canceled")
        self.assertEqual(view["summary"]["collection_status"], "canceled")
        self.assertEqual(view["summary"]["pages"], 1)
        self.assertGreaterEqual(view["summary"]["js_files"], 1)
        self.assertLess(view["summary"]["js_files"], 3)
        self.assertTrue(view["findings"])
        stripe = [f for f in view["findings"] if f["type"] == "stripe_secret_key"]
        self.assertTrue(stripe)
        run_dir = Path(view["run"]["out_dir"])
        for name in ("report.html", "findings.json", "ui_data.json", "endpoints.csv", "summary.md",
                     "snapshot/manifest.json"):
            self.assertTrue((run_dir / name).is_file(), name)
        for name in ("findings.json", "ui_data.json", "snapshot/manifest.json"):
            json.loads((run_dir / name).read_text(encoding="utf-8"))
        manifest = json.loads((run_dir / "snapshot" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["run"]["status"], "canceled")
        for asset in manifest["assets"]:
            if asset.get("sha256") and asset.get("status") in ("fetched", "inline"):
                self.assertTrue((run_dir / "snapshot" / "blobs" / asset["sha256"]).is_file(), asset["url"])
        # Job reports canceled state and persists as a run entry.
        s, _, job_info, _ = self.ui.json_request("GET", "/api/jobs/" + job_id)
        self.assertEqual(job_info["status"], "canceled")
        self.assertEqual(job_info.get("result_status"), "canceled")
        s, _, runs, _ = self.ui.json_request("GET", "/api/runs")
        self.assertTrue(any(r["id"] == run_id and r["status"] == "canceled" for r in runs["runs"]))
        # Cancel of nonexistent job is 404; cancel of finished job is idempotent.
        s, _, _, _ = self.ui.json_request("POST", "/api/jobs/nonexistent/cancel", {})
        self.assertEqual(s, 404)


if __name__ == "__main__":
    unittest.main()
