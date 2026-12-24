"""CLI integration tests for local scans, JSON inputs, exports and safety checks."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from bundlescope import cli
from tests.support.synthetic import FIXTURE_SK_CONFIG, materialize_tree

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "site"
CONFIG_SECRET = FIXTURE_SK_CONFIG
CONFIG_FP = hashlib.sha256(CONFIG_SECRET.encode()).hexdigest()


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._fixture_tmp = tempfile.TemporaryDirectory(prefix="bs-cli-fixture-")
        cls.materialized_fixture = materialize_tree(FIXTURE, Path(cls._fixture_tmp.name) / "site")

    @classmethod
    def tearDownClass(cls):
        cls._fixture_tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_parser_defaults_and_repeatable_inputs(self):
        p = cli.build_parser()
        args = p.parse_args([])
        self.assertFalse(args.ui)
        self.assertEqual(args.port, 8765)
        self.assertFalse(args.include_subdomains)
        self.assertFalse(args.show_secrets)
        self.assertEqual(args.preset, "standard")
        args2 = p.parse_args(["example.com", "--json-file", "a.json", "--json-file", "b.json",
                              "--include-subdomains", "--ui", "--port", "9999", "--no-open"])
        self.assertEqual(args2.json_file, ["a.json", "b.json"])
        self.assertTrue(args2.include_subdomains)
        self.assertEqual(args2.port, 9999)
        self.assertTrue(args2.no_open)

    def test_local_scan_with_repeatable_json_inputs_and_zip(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-cli-"))
        out = tmp / "out"
        state = tmp / "state"
        zip_path = tmp / "export.zip"
        rules = tmp / "rules.json"
        rules.write_text(json.dumps({"rules": [{
            "type": "fixture_triage_note", "pattern": "TODO remove debug only",
            "classification": "review", "severity": "low", "confidence": 0.5,
            "rationale": "CLI custom rule."}]}), encoding="utf-8")
        supp = tmp / "suppressions.json"
        supp.write_text(json.dumps({"suppressions": [{"fingerprint": CONFIG_FP}]}), encoding="utf-8")
        prev = tmp / "previous-findings.json"
        prev.write_text(json.dumps({"schema_version": 1, "findings": [{"fingerprint": "0" * 64}],
                                    "endpoints": [{"method": "GET", "endpoint": "/api/removed"}]}),
                        encoding="utf-8")
        code, stdout, stderr = self.run_cli([
            "--local-dir", str(self.materialized_fixture), "--out", str(out), "--state-dir", str(state),
            "--json-file", str(rules), "--json-file", str(supp), "--json-file", str(prev),
            "--export-zip", str(zip_path), "--quiet"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Output:", stdout)
        for name in ("report.html", "findings.json", "ui_data.json", "summary.md", "endpoints.csv"):
            self.assertTrue((out / name).is_file(), name)
        data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        custom = [f for f in data["findings"] if f["type"] == "fixture_triage_note"]
        self.assertEqual(len(custom), 1)
        self.assertTrue(custom[0]["custom"])
        suppressed = [f for f in data["findings"] if f["fingerprint"] == CONFIG_FP]
        self.assertTrue(suppressed and suppressed[0]["suppressed"])
        self.assertTrue(data["diff"]["available"])
        self.assertIn("0" * 64, data["diff"]["findings"]["removed"])
        self.assertIn("GET /api/removed", data["diff"]["endpoints"]["removed"])
        self.assertTrue(data["run"]["diff_summary"])
        # Default reports remain redacted; explicit suppression does not expose raw values.
        for name in ("findings.json", "ui_data.json", "report.html", "summary.md"):
            self.assertNotIn(CONFIG_SECRET, (out / name).read_text(encoding="utf-8"), name)
        # Imported suppressions persist in the explicit state directory.
        sfile = state / "suppressions" / "local.json"
        self.assertTrue(sfile.is_file())
        self.assertIn(CONFIG_FP, sfile.read_text(encoding="utf-8"))
        # Default ZIP export is redacted and contains no snapshot blobs.
        self.assertTrue(zip_path.is_file())
        z = zipfile.ZipFile(zip_path)
        self.assertFalse(any(n.startswith("snapshot/") for n in z.namelist()))
        self.assertNotIn(CONFIG_SECRET.encode(), b"".join(z.read(n) for n in z.namelist()))
        self.assertNotIn(CONFIG_SECRET, stdout + stderr)

    def test_show_secrets_and_snapshot_zip_flag(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-cli-show-"))
        src = tmp / "src"
        src.mkdir()
        (src / "app.js").write_text('const apiKey = "%s";\nfetch("/api/x");\n' % CONFIG_SECRET,
                                    encoding="utf-8")
        out = tmp / "out"
        state = tmp / "state"
        default_zip = tmp / "redacted.zip"
        snapshot_zip = tmp / "snapshot.zip"
        code, stdout, stderr = self.run_cli([
            "--local-dir", str(src), "--out", str(out), "--state-dir", str(state),
            "--show-secrets", "--export-zip", str(default_zip)])
        self.assertEqual(code, 0, stderr)
        raw = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        stripe = [f for f in raw["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertEqual(stripe["raw_value"], CONFIG_SECRET)
        # CLI summary prints only the masked form, never raw.
        self.assertNotIn(CONFIG_SECRET, stdout + stderr)
        self.assertIn("sk_l…IjKl", stdout)
        # Even for a show-secrets run the default ZIP is regenerated redacted.
        z = zipfile.ZipFile(default_zip)
        names = z.namelist()
        self.assertFalse(any(n.startswith("snapshot/") for n in names))
        self.assertNotIn(CONFIG_SECRET.encode(), z.read("findings.json"))
        self.assertNotIn(CONFIG_SECRET.encode(), z.read("report.html"))
        # Snapshot ZIP must be explicitly requested and carries the warning + raw blob.
        code, stdout, stderr = self.run_cli([
            "--local-dir", str(src), "--out", str(tmp / "out2"), "--state-dir", str(state),
            "--export-zip", str(snapshot_zip), "--zip-include-snapshot", "--quiet"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("includes raw snapshot", stdout)
        z2 = zipfile.ZipFile(snapshot_zip)
        self.assertIn("SENSITIVE-EVIDENCE-WARNING.txt", z2.namelist())
        self.assertTrue(any(n.startswith("snapshot/blobs/") for n in z2.namelist()))
        self.assertIn(CONFIG_SECRET.encode(),
                      b"".join(z2.read(n) for n in z2.namelist() if n.startswith("snapshot/blobs/")))
        self.assertNotIn(CONFIG_SECRET.encode(), z2.read("findings.json"))

    def test_cli_safety_and_error_exit_codes(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-cli-err-"))
        code, _, err = self.run_cli(["--zip-include-snapshot", "--local-dir", str(self.materialized_fixture)])
        self.assertEqual(code, 2)
        self.assertIn("requires --export-zip", err)
        code, _, err = self.run_cli(["--include-subdomains"])
        self.assertEqual(code, 2)
        self.assertIn("needs a target or --scope", err)
        code, _, err = self.run_cli([])
        self.assertEqual(code, 2)
        code, _, err = self.run_cli(["--local-dir", str(tmp / "missing"), "--state-dir", str(tmp / "state")])
        self.assertEqual(code, 2)
        self.assertIn("Local directory not found", err)
        # UI port validation fails before any long-running serve call.
        code, _, err = self.run_cli(["--ui", "--port", "70000", "--no-open", "--state-dir", str(tmp / "state")])
        self.assertEqual(code, 2)
        self.assertIn("cannot start UI", err)
        # Nonexistent JSON file is a non-fatal import warning rather than a crash.
        out = tmp / "out"
        code, stdout, stderr = self.run_cli([
            "--local-dir", str(self.materialized_fixture), "--out", str(out), "--state-dir", str(tmp / "state"),
            "--json-file", str(tmp / "missing.json"), "--quiet"])
        self.assertEqual(code, 0, stderr)
        data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        self.assertTrue(data.get("import_errors") or data.get("import_warnings"))


if __name__ == "__main__":
    unittest.main()
