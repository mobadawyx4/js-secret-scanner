"""Local UI loopback, token, Host/Origin, CSRF, headers and static UI checks."""
from __future__ import annotations

import unittest
from urllib.parse import quote

from bundlescope.ui_assets import UI_HTML
from bundlescope.ui_server import make_server
from tests.support.ui_helpers import UIClient


class UISecurityTests(unittest.TestCase):
    def setUp(self):
        self.ui = UIClient()

    def tearDown(self):
        self.ui.close()

    def test_loopback_binding_only_and_valid_port(self):
        self.assertEqual(self.ui.server.server_address[0], "127.0.0.1")
        self.assertTrue(0 < self.ui.port < 65536)
        self.assertTrue(self.ui.server.ui_url.startswith("http://127.0.0.1:%d/?token=" % self.ui.port))
        for bad in (-1, 65536):
            with self.assertRaises(OSError):
                make_server(port=bad, state=self.ui.state, open_browser=False)
        self.assertNotIn("0.0.0.0", self.ui.server.ui_url)

    def test_html_token_host_checks_and_security_headers(self):
        # Missing token: 401. Bad token: 401. Query token: 200.
        s, _, raw = self.ui.request("GET", "/", token=False)
        self.assertEqual(s, 401)
        self.assertIn(b"Missing or invalid access token", raw)
        s, _, _ = self.ui.request("GET", "/?token=" + quote(self.ui.token), token=False)
        self.assertEqual(s, 200)
        s, _, _ = self.ui.request("GET", "/", token=False, token_value="wrong")
        self.assertEqual(s, 401)
        # CSRF token is not accepted as an access token.
        s, _, _ = self.ui.request("GET", "/", token=False, token_value=self.ui.csrf)
        self.assertEqual(s, 401)

        s, hs, raw = self.ui.request("GET", "/?token=" + quote(self.ui.token), token=False)
        self.assertEqual(s, 200)
        body = raw.decode("utf-8")
        self.assertIn("js-secret-scanner", body)
        self.assertEqual(hs.get("x-frame-options"), "DENY")
        self.assertEqual(hs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hs.get("cache-control"), "no-store")
        csp = hs.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("Access-Control-Allow-Origin", hs)

        # Strict Host allowlist even when token is valid.
        for host in ("evil.test", "127.0.0.1:9999", "127.0.0.1:" + str(self.ui.port) + ".evil.test"):
            s, _, _ = self.ui.request("GET", "/api/state", headers={"Host": host})
            self.assertEqual(s, 403, host)
        s, _, _ = self.ui.request("GET", "/api/state", headers={"Host": "localhost:%d" % self.ui.port})
        self.assertEqual(s, 200)
        s, _, _ = self.ui.request("GET", "/", token=False, headers={"Host": "evil.test"})
        self.assertEqual(s, 403)

    def test_state_csrf_origin_referer_sec_fetch_and_no_cors(self):
        s, hs, state, _ = self.ui.json_request("GET", "/api/state")
        self.assertEqual(s, 200)
        self.assertEqual(state["app"], "js-secret-scanner")
        self.assertEqual(state["csrf_token"], self.ui.csrf)
        self.assertEqual(set(state["presets"]), {"quick", "standard", "deep"})
        self.assertIn("runs", state)
        self.assertIn("watch", state)
        self.assertNotIn("access-control-allow-origin", hs)

        # Token required on APIs, including /api/runs and export.
        for path in ("/api/state", "/api/runs", "/api/jobs", "/api/watch"):
            s, _, _ = self.ui.request("GET", path, token=False)
            self.assertEqual(s, 401, path)
        s, _, _ = self.ui.request("GET", "/api/state", token=False, token_value="bad")
        self.assertEqual(s, 401)

        # State-changing request requires CSRF and a same-origin Origin/Referer.
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"}, csrf=False)
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"X-CSRF-Token": "wrong"})
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"}, origin=False)
        self.assertEqual(s, 200)  # Origin header is optional for non-browser clients...
        # ...but a supplied Origin must be allowed.
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Origin": "https://evil.example"})
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Origin": "null"})
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Referer": "https://evil.example/page"})
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Referer": "http://127.0.0.1:%d/" % self.ui.port})
        self.assertEqual(s, 200)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "example.com"},
                                          headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(s, 200)
        # GET is not origin-gated (read-only), but bad Host/token still apply.
        s, _, _, _ = self.ui.json_request("GET", "/api/state", headers={"Origin": "https://evil.example"})
        self.assertEqual(s, 200)
        # No CORS preflight support.
        s, hs, raw = self.ui.request("OPTIONS", "/api/state", headers={"Origin": "https://evil.example"})
        self.assertEqual(s, 405)
        self.assertNotIn("access-control-allow-origin", hs)
        # DELETE is state-changing too.
        s, _, _, _ = self.ui.json_request("DELETE", "/api/runs/does-not-exist", csrf=False)
        self.assertEqual(s, 403)
        s, _, _, _ = self.ui.json_request("DELETE", "/api/runs/does-not-exist")
        self.assertEqual(s, 404)
        # Oversized/malformed body rejected safely.
        s, _, _, _ = self.ui.json_request("POST", "/api/preview-scope", {"target": "x" * 20},
                                          headers={"Content-Length": str(10 * 1024 * 1024)})
        self.assertIn(s, (400, 422))

    def test_ui_assets_self_contained_and_include_required_controls(self):
        for forbidden in ("http://", "https://cdn", "fonts.googleapis", "unpkg", "jsdelivr"):
            self.assertNotIn(forbidden, UI_HTML)
        self.assertNotIn("Access-Control-Allow-Origin", UI_HTML)
        for text in ("quick", "standard", "deep", "include-subdomains", "tab-overview",
                     "tab-findings", "tab-endpoints", "tab-files", "tab-diff", "tab-runs",
                     "dir=\"rtl\"", "العربية", "data-theme", "watch", "include_snapshot",
                     "reveal", "unsuppress", "suppress", "copyEvidence", "note"):
            self.assertIn(text, UI_HTML, text)
        # Include-subdomains checkbox is not pre-checked by default.
        self.assertIn('<input type="checkbox" id="include-subdomains">', UI_HTML)
        self.assertNotIn('id="include-subdomains" checked', UI_HTML)


if __name__ == "__main__":
    unittest.main()
