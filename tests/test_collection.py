"""Collector integration tests: scope gate, fixture completeness and HAR inputs."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bundlescope.collect.http import HttpClient, ScopeRefused
from bundlescope.collect.scope import Scope
from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan
from tests.support.fixture_server import (FIXTURE_DIR, FixtureSiteServer, OutOfScopeTrapServer,
                                          start_server, stop_server)
from tests.support.synthetic import HEADER_API_KEY_VALUE, HEADER_AUTH_VALUE, materialize_file


class FixtureCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trap = OutOfScopeTrapServer()
        cls.trap_thread = start_server(cls.trap)
        cls.site = FixtureSiteServer(FIXTURE_DIR, "http://localhost:%d" % cls.trap.server_address[1])
        cls.site_thread = start_server(cls.site)
        cls.tmp = tempfile.TemporaryDirectory(prefix="bs-fixture-")
        opts = options_for_preset("deep")
        opts.update({"rate": 1000, "timeout": 5, "retries": 0, "depth": 2,
                     "max_files": 100, "max_pages": 20})
        cls.result = run_scan(ScanRequest(
            target="http://127.0.0.1:%d/" % cls.site.server_address[1],
            out_dir=str(Path(cls.tmp.name) / "out"), preset="deep", options=opts))
        cls.data = cls.result["report_data"]
        cls.expected = json.loads((FIXTURE_DIR / "expected_assets.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.site, cls.site_thread)
        stop_server(cls.trap, cls.trap_thread)
        cls.tmp.cleanup()

    def test_fixture_collection_completeness(self):
        summary = self.data["summary"]
        self.assertEqual(self.result["status"], "done")
        self.assertEqual(summary["pages"], 3)
        self.assertEqual(summary["js_files"], 8)
        self.assertEqual(summary["maps"], 2)
        self.assertEqual(summary["json_files"], 2)
        self.assertEqual(summary["manifests"], 1)
        requested = {r["path"] for r in self.site.requests}
        for p in self.expected["in_scope_pages"] + self.expected["in_scope_maps"]:
            self.assertIn(p, requested, p)
        for p in self.expected["in_scope_js"] + self.expected["in_scope_json"]:
            if p.startswith("/#"):
                continue  # inline script/JSON, not an HTTP request
            self.assertIn(p, requested, p)
        urls = {a["url"] for a in self.data["assets"]}
        self.assertTrue(any("#inline-js-1" in u for u in urls))
        self.assertTrue(any("#inline-json-1" in u for u in urls))
        # Inline source map body and external maps are both present in snapshot blobs.
        snap_dir = Path(self.result["out_dir"]) / "snapshot" / "blobs"
        self.assertEqual(len(list(snap_dir.iterdir())), len({a["sha256"] for a in self.data["assets"] if a["sha256"]}))

    def test_expected_finding_types_and_source_map_originals(self):
        found = {f["type"] for f in self.data["findings"]}
        self.assertEqual(found, set(self.expected["expected_finding_types"]))
        origins = {(f["type"], f["source"].rsplit("/", 1)[-1]) for f in self.data["findings"]}
        self.assertIn(("stripe_secret_key", "vendor-original.ts"), origins)
        self.assertIn(("stripe_secret_key", "chunk.ts"), origins)
        self.assertIn(("private_key", "vendor.js"), origins)
        # Source-map-only secret is reported at the original source location, not the generated bundle line.
        sm_finding = [f for f in self.data["findings"] if f["source"].endswith("vendor-original.ts")][0]
        self.assertEqual(sm_finding["line"], 1)
        self.assertGreater(len(sm_finding["context"]), 0)

    def test_out_of_scope_references_are_listed_never_requested(self):
        self.assertEqual(self.trap.requests, [])
        requested_paths = {r["path"] for r in self.site.requests}
        for marker in self.expected["out_of_scope_markers"]:
            self.assertNotIn(marker, requested_paths, marker)
        oos_urls = [item["url"] for item in self.data["out_of_scope"]]
        # API fetches to out-of-scope hosts are listed as referenced endpoints as well.
        reference_urls = oos_urls + [e.get("endpoint", "") for e in self.data["endpoints"]]
        for marker in self.expected["out_of_scope_markers"]:
            self.assertTrue(any(marker in u for u in reference_urls), marker)
        self.assertGreaterEqual(self.data["summary"]["skipped_out_of_scope"], len(self.expected["out_of_scope_markers"]))
        # Redirect to out-of-scope is also recorded and not followed.
        self.assertTrue(any("/redirected-page" in u for u in oos_urls))
        # Trap's planted marker never appears anywhere in the snapshot or reports.
        for p in Path(self.result["out_dir"]).rglob("*"):
            if p.is_file():
                self.assertNotIn(b"OUT_OF_SCOPE_TRAP", p.read_bytes(), str(p))

    def test_requested_only_assets_and_auth_origin_scope(self):
        # Every requested fixture path is from the fixture site itself; the only hosts requested are the fixture origin.
        for req in self.site.requests:
            self.assertIn(req["host"], ("127.0.0.1:%d" % self.site.server_address[1],))
        self.assertTrue(any(r["path"] == "/redirect-in-scope" for r in self.site.requests))


class HarInputTests(unittest.TestCase):
    def test_har_preloaded_bundles_analyzed_and_out_of_scope_ignored(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-har-"))
        opts = options_for_preset("standard")
        opts.update({"rate": 1000, "timeout": 2, "retries": 0})
        root = Path(__file__).resolve().parents[1]
        har_copy = materialize_file(root / "fixtures/har/sample-logged-in.har",
                                    Path(tempfile.mkdtemp(prefix="bs-har-src-")) / "sample-logged-in.har")
        res = run_scan(ScanRequest(
            scope_file=str(root / "fixtures/har/sample-scope.txt"),
            har_files=[str(har_copy)],
            out_dir=str(tmp / "out"), preset="standard", options=opts))
        data = res["report_data"]
        self.assertEqual(res["status"], "done")
        types = {f["type"] for f in data["findings"]}
        self.assertTrue({"stripe_secret_key", "webhook_signing_secret", "firebase_api_key",
                         "sentry_dsn", "feature_flag"}.issubset(types))
        # Two in-scope stripe secrets (har-bundle.js and config.json); the out-of-scope one is never analyzed.
        self.assertEqual(sum(1 for f in data["findings"] if f["type"] == "stripe_secret_key"), 2)
        self.assertFalse(any("ShouldNeverBeAnalyzed" in json.dumps(f) for f in data["findings"]))
        self.assertTrue(any("cdn.external.test" in o["url"] for o in data["out_of_scope"]))
        eps = {(e["method"], e["endpoint"]) for e in data["endpoints"]}
        self.assertIn(("GET", "/api/har/orders"), eps)
        self.assertIn(("POST", "/api/har/orders"), eps)
        self.assertIn(("GET", "/api/har/status"), eps)
        self.assertIn(("GET", "/api/har/public"), eps)
        # Base64-encoded logged-in HAR body was decoded and analyzed.
        self.assertTrue(any("har-public.js" in f["source"] for f in data["findings"]))


class ScopeGateTests(unittest.TestCase):
    def test_subdomain_off_refuses_without_network(self):
        scope = Scope.from_hosts(["example.com"])
        client = HttpClient(scope, rate=1000, timeout=1, retries=0)
        with self.assertRaises(ScopeRefused):
            client.fetch("https://api.example.com/app.js")
        self.assertEqual(client.request_count, 0)
        # Opt-in scope would allow the URL through the gate (network not attempted in this test:
        # only assert classification via Scope.matches so no external call is made).
        self.assertTrue(Scope.from_hosts(["example.com"], include_subdomains=True).matches("https://api.example.com/app.js"))

    def test_forbidden_header_file_names_and_header_scope(self):
        from bundlescope.collect.http import load_header_file
        tmp = Path(tempfile.mkdtemp())
        good = tmp / "headers.txt"
        good.write_text("# auth headers\nAuthorization: Bearer secret-token\nX-Api-Key: top-secret\n", encoding="utf-8")
        headers = load_header_file(str(good))
        self.assertEqual(headers["Authorization"], "Bearer secret-token")
        bad = tmp / "bad.txt"
        bad.write_text("Host: evil.example\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_header_file(str(bad))
        scope = Scope.from_hosts(["example.com"])
        from bundlescope.core.urlutil import origin_of
        client = HttpClient(scope, auth_headers=headers, auth_origins={origin_of("https://example.com")})
        self.assertIn("Authorization", client._headers_for("https://example.com/a.js"))
        # Cross-origin redirect target helper: headers are dropped for other origins.
        self.assertNotIn("Authorization", client._headers_for("https://api.example.com/a.js"))


class HeaderFileSecrecyTests(unittest.TestCase):
    def test_header_file_values_added_to_seed_requests_but_never_persisted_or_logged(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-header-"))
        auth_value = HEADER_AUTH_VALUE
        api_key = HEADER_API_KEY_VALUE
        headers = tmp / "headers.txt"
        headers.write_text("# local auth\nAuthorization: %s\nX-Api-Key: %s\n" % (auth_value, api_key),
                           encoding="utf-8")
        trap = OutOfScopeTrapServer()
        trap_thread = start_server(trap)
        site = FixtureSiteServer(FIXTURE_DIR, "http://localhost:%d" % trap.server_address[1])
        site_thread = start_server(site)
        try:
            opts = options_for_preset("deep")
            opts.update({"rate": 1000, "timeout": 5, "retries": 0, "depth": 2,
                         "max_files": 100, "max_pages": 20})
            result = run_scan(ScanRequest(
                target="http://127.0.0.1:%d/" % site.server_address[1],
                out_dir=str(tmp / "out"), preset="deep", options=opts,
                header_file=str(headers)))
            self.assertEqual(result["status"], "done")
            # The header file was used only on allowed seed-origin requests.
            self.assertTrue(any(r.get("authorization") == auth_value for r in site.requests))
            self.assertTrue(any(r.get("x_api_key") == api_key for r in site.requests))
            self.assertEqual(trap.requests, [])
            # Values never reach result/report/manifest/blob/metadata files.
            self.assertNotIn(auth_value, json.dumps(result, default=str))
            self.assertNotIn(api_key, json.dumps(result, default=str))
            out = Path(result["out_dir"])
            for p in out.rglob("*"):
                if p.is_file():
                    raw = p.read_bytes()
                    self.assertNotIn(auth_value.encode(), raw, str(p))
                    self.assertNotIn(api_key.encode(), raw, str(p))
            # Metadata-level headers are not stored in the manifest either.
            manifest = json.loads((out / "snapshot" / "manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("Authorization", json.dumps(manifest))
            self.assertNotIn("header_file", json.dumps(manifest))
        finally:
            stop_server(site, site_thread)
            stop_server(trap, trap_thread)


if __name__ == "__main__":
    unittest.main()
