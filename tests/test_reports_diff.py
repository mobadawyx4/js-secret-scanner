"""Reports, redaction/ZIP, report XSS escaping and diff tests."""
from __future__ import annotations
from tests.support.synthetic import (
    DIFF_ADDED_SECRET, DIFF_REMOVED_SECRET, REPORT_PUBLIC, REPORT_SECRET,
)

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from bundlescope.diff import compute_diff, diff_from_import
from bundlescope.models import AnalysisResult, Asset, Endpoint, Finding
from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan
from bundlescope.reports import build_export_zip, redacted_copy, report_html


SECRET = REPORT_SECRET
SECRET_PUBLIC = REPORT_PUBLIC


def _scan_local(path: Path, tag: str, show_secrets: bool = False, diff_from: str = ""):
    out = Path(tempfile.mkdtemp(prefix="bs-report-%s-" % tag)) / "out"
    opts = options_for_preset("standard")
    opts.update({"rate": 1000, "timeout": 5, "retries": 0})
    return run_scan(ScanRequest(local_dir=str(path), out_dir=str(out), preset="standard",
                                options=opts, show_secrets=show_secrets, snapshot=True,
                                diff_from=diff_from))


class ReportRedactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = Path(tempfile.mkdtemp(prefix="bs-report-src-"))
        cls.xss = "<script>alert('xss')</script>"
        (cls.src / "app.js").write_text(
            'const note = "%s";\n' % cls.xss.replace('"', '\\"') +
            'const apiKey = "%s";\n' % SECRET +
            'const pubKey = "%s";\n' % SECRET_PUBLIC +
            'fetch("/api/report-orders?status=open", { method: "POST", headers: {"X-CSRF-Token": csrf} });\n',
            encoding="utf-8")
        cls.result = _scan_local(cls.src, "default")
        cls.data = cls.result["report_data"]
        cls.out = Path(cls.result["out_dir"])

    def test_default_reports_are_redacted_and_snapshot_is_raw(self):
        self.assertEqual(self.result["status"], "done")
        self.assertNotIn("raw_value", json.dumps(self.data["findings"]))
        for name in ("findings.json", "ui_data.json", "report.html", "summary.md", "endpoints.csv"):
            text = (self.out / name).read_text(encoding="utf-8")
            self.assertNotIn(SECRET, text, name)
        # The raw snapshot blob is intentionally verbatim and holds the original asset bytes.
        blobs = list((self.out / "snapshot" / "blobs").iterdir())
        self.assertTrue(blobs)
        self.assertTrue(any(SECRET.encode() in p.read_bytes() for p in blobs))
        # Snapshot manifest itself does not include the extracted raw secret.
        man = (self.out / "snapshot" / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, man)

    def test_html_report_escapes_xss_payload(self):
        html = (self.out / "report.html").read_text(encoding="utf-8")
        # Even though the raw script literal sits in the analyzed file, the
        # default report never echoes it as executable markup (known values are
        # redacted from context and all cells are HTML-escaped).
        self.assertNotIn("<script>alert('xss')</script>", html)
        payload = "<img src=x onerror=alert(1)><script>alert('report')</script>"
        data = json.loads((self.out / "ui_data.json").read_text(encoding="utf-8"))
        data["findings"] = [{
            "id": "f" * 16, "type": "review_item<script>alert(2)</script>",
            "classification": "review", "severity": "low", "confidence": 0.5,
            "rationale": payload, "masked_value": payload, "fingerprint": "a" * 64,
            "source": "https://x.test/%3Cscript%3E", "line": 1, "column": 1,
            "context": payload, "note": payload, "key_path": "$.note",
        }]
        data["endpoints"] = [{"method": "GET", "endpoint": "/api/<img src=x onerror=alert(3)>",
                              "query_params": ["<b>q</b>"], "body_params": [], "auth_hints": ["<i>x</i>"],
                              "source": "https://x.test/<svg onload=alert(4)>", "line": 1, "column": 1}]
        data["out_of_scope"] = [{"url": "https://evil.test/<script>alert(5)</script>", "referenced_from": "x", "kind": "js"}]
        rendered = report_html(data)
        self.assertNotIn(payload, rendered)
        self.assertNotIn("<img src=x onerror=alert(1)>", rendered)
        self.assertNotIn("<script>alert('report')</script>", rendered)
        self.assertNotIn("<script>alert(2)</script>", rendered)
        self.assertNotIn("<img src=x onerror=alert(3)>", rendered)
        self.assertNotIn("<svg onload=alert(4)>", rendered)
        self.assertNotIn("<script>alert(5)</script>", rendered)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", rendered)
        self.assertIn("&lt;script&gt;alert(5)&lt;/script&gt;", rendered)
        # JSON/CSV/MD are data formats; summary markdown still contains no raw secret.
        md = (self.out / "summary.md").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, md)
        # The masked value keeps only a tiny prefix/suffix.
        stripe = [f for f in self.data["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertEqual(stripe["masked_value"], "sk_l…EfGh")
        self.assertEqual(stripe["classification"], "likely_secret")

    def test_default_zip_is_redacted_and_has_no_snapshot(self):
        raw = self.result["report_data"]
        raw_with_secret = json.loads(json.dumps(raw))
        raw_with_secret["findings"][0]["raw_value"] = SECRET
        self.assertNotIn("raw_value", json.dumps(redacted_copy(raw_with_secret)["findings"][0]))
        z = zipfile.ZipFile(io.BytesIO(build_export_zip(self.out, include_snapshot=False)))
        names = z.namelist()
        self.assertEqual(set(names), {"report.html", "findings.json", "endpoints.csv", "summary.md", "README.txt"})
        self.assertFalse(any(n.startswith("snapshot/") for n in names))
        joined = b"".join(z.read(n) for n in names)
        self.assertNotIn(SECRET.encode(), joined)
        self.assertIn(b"Redacted js-secret-scanner export", joined)

    def test_snapshot_zip_warns_and_contains_raw_blobs_but_redacted_reports(self):
        z = zipfile.ZipFile(io.BytesIO(build_export_zip(self.out, include_snapshot=True)))
        names = set(z.namelist())
        self.assertIn("SENSITIVE-EVIDENCE-WARNING.txt", names)
        self.assertIn("snapshot/manifest.json", names)
        self.assertTrue(any(n.startswith("snapshot/blobs/") for n in names))
        self.assertIn(b"explicitly includes the raw snapshot", z.read("SENSITIVE-EVIDENCE-WARNING.txt"))
        # Reports inside the snapshot ZIP are still regenerated from redacted data.
        self.assertNotIn(SECRET.encode(), z.read("findings.json"))
        self.assertNotIn(SECRET.encode(), z.read("report.html"))
        blob_bytes = b"".join(z.read(n) for n in names if n.startswith("snapshot/blobs/"))
        self.assertIn(SECRET.encode(), blob_bytes)

    def test_show_secrets_explicit_raw_only_and_zip_still_redacted(self):
        res = _scan_local(self.src, "show", show_secrets=True)
        out = Path(res["out_dir"])
        raw_json = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        stripe = [f for f in raw_json["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertEqual(stripe["raw_value"], SECRET)
        self.assertIn(SECRET, (out / "report.html").read_text(encoding="utf-8"))
        # ui_data.json is always redacted, and UI default ZIP uses it even for show-secrets runs.
        self.assertNotIn(SECRET, (out / "ui_data.json").read_text(encoding="utf-8"))
        z = zipfile.ZipFile(io.BytesIO(build_export_zip(out, include_snapshot=False)))
        joined = b"".join(z.read(n) for n in z.namelist())
        self.assertNotIn(SECRET.encode(), joined)


class DiffTests(unittest.TestCase):
    def test_compute_diff_assets_endpoints_findings_flags_hosts(self):
        def finding(fp, ftype="stripe_secret_key", flag=False):
            return Finding(id=fp[:8] + "00000000", type="feature_flag" if flag else ftype,
                           classification="review", severity="low", confidence=0.5,
                           rationale="r", masked_value="…", fingerprint=fp, source="u",
                           line=1, column=1, context="")
        prev_a = AnalysisResult(findings=[finding("a" * 64), finding("b" * 64, flag=True)],
                                endpoints=[Endpoint(endpoint="/api/old", method="GET")],
                                referenced_hosts=["old.example.com"])
        cur_a = AnalysisResult(findings=[finding("a" * 64), finding("c" * 64), finding("d" * 64, flag=True)],
                               endpoints=[Endpoint(endpoint="/api/new", method="POST")],
                               referenced_hosts=["new.example.com"])
        prev_assets = [Asset(url="https://x.test/a.js", kind="js", status="fetched", sha256="1" * 64),
                       Asset(url="https://x.test/old.js", kind="js", status="fetched", sha256="2" * 64)]
        cur_assets = [Asset(url="https://x.test/a.js", kind="js", status="fetched", sha256="3" * 64),
                      Asset(url="https://x.test/new.js", kind="js", status="fetched", sha256="4" * 64)]
        d = compute_diff(cur_assets, cur_a, prev_assets, prev_a, "prev")
        self.assertTrue(d["available"])
        self.assertEqual(d["js_files"]["added"], ["https://x.test/new.js"])
        self.assertEqual(d["js_files"]["removed"], ["https://x.test/old.js"])
        self.assertEqual(d["js_files"]["changed"][0]["url"], "https://x.test/a.js")
        self.assertEqual(d["endpoints"]["added"], ["POST /api/new"])
        self.assertEqual(d["endpoints"]["removed"], ["GET /api/old"])
        self.assertEqual(d["findings"]["added"], ["c" * 64, "d" * 64])
        self.assertEqual(d["findings"]["removed"], ["b" * 64])
        self.assertEqual(d["flags"]["added"], ["d" * 64 + ":u"])
        self.assertEqual(d["flags"]["removed"], ["b" * 64 + ":u"])
        self.assertEqual(d["hosts"]["added"], ["new.example.com"])
        self.assertEqual(d["hosts"]["removed"], ["old.example.com"])
        self.assertIn("changed JS file", d["summary"])
        # No-change diff summary.
        same = compute_diff(cur_assets, cur_a, cur_assets, cur_a)
        self.assertEqual(same["summary"], "No changes detected.")
        self.assertFalse(any(same["counts"][k] for k in same["counts"]))

    def test_diff_from_imported_findings(self):
        cur = AnalysisResult(findings=[Finding(id="0" * 16, type="webhook_signing_secret",
                                               classification="likely_secret", severity="high",
                                               confidence=0.9, rationale="r", masked_value="wh…xx",
                                               fingerprint="e" * 64, source="u", line=1, column=1,
                                               context="")],
                             endpoints=[Endpoint(endpoint="/api/new", method="POST")])
        d = diff_from_import(cur, {"fingerprints": ["f" * 64],
                                   "endpoints": [{"method": "GET", "endpoint": "/api/old"}]})
        self.assertEqual(d["findings"]["added"], ["e" * 64])
        self.assertEqual(d["findings"]["removed"], ["f" * 64])
        self.assertEqual(d["endpoints"]["added"], ["POST /api/new"])
        self.assertEqual(d["endpoints"]["removed"], ["GET /api/old"])
        self.assertEqual(d["previous_label"], "imported findings.json")

    def test_run_scan_diff_against_previous_local_output(self):
        src = Path(tempfile.mkdtemp(prefix="bs-diff-src-"))
        (src / "app.js").write_text(
            'const oldSecret = "%s";\n' % DIFF_REMOVED_SECRET +
            'fetch("/api/old-diff", { method: "GET" });\n', encoding="utf-8")
        (src / "flags.json").write_text(json.dumps({"featureFlags": {"oldFlag": True, "sameFlag": True}}),
                                       encoding="utf-8")
        first = _scan_local(src, "one")
        self.assertEqual(first["status"], "done")
        # A first run with no diff/import baseline has no diff block.
        self.assertIsNone(first["report_data"]["diff"])

        (src / "app.js").write_text(
            'const newSecret = "%s";\n' % DIFF_ADDED_SECRET +
            'fetch("/api/new-diff", { method: "POST" });\n', encoding="utf-8")
        (src / "flags.json").write_text(json.dumps({"featureFlags": {"newFlag": True, "sameFlag": True}}),
                                       encoding="utf-8")
        second = _scan_local(src, "two", diff_from=str(Path(first["out_dir"])))
        d = second["report_data"]["diff"]
        self.assertTrue(d["available"])
        self.assertEqual(len(d["findings"]["added"]), 1)
        self.assertEqual(len(d["findings"]["removed"]), 1)
        self.assertEqual(d["endpoints"]["added"], ["POST /api/new-diff"])
        self.assertEqual(d["endpoints"]["removed"], ["GET /api/old-diff"])
        self.assertEqual(len(d["flags"]["added"]), 1)
        self.assertEqual(len(d["flags"]["removed"]), 1)
        self.assertTrue((Path(second["out_dir"]) / "report.html").read_text(encoding="utf-8").find("Changes vs previous") >= 0)


if __name__ == "__main__":
    unittest.main()
