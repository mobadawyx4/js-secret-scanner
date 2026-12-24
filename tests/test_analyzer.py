"""Analyzer, key-path classification, custom-rule and corpus evaluation tests."""
from __future__ import annotations
from tests.support.synthetic import (
    ANALYZER_BASE64_BLOB, ANALYZER_PUBLIC, ANALYZER_SECRET, OAUTH_CLIENT_ID,
)

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan


def _scan_local(path: Path, json_objects=None):
    tmp = Path(tempfile.mkdtemp(prefix="bs-analyzer-"))
    opts = options_for_preset("standard")
    opts.update({"rate": 1000, "timeout": 5, "retries": 0})
    return run_scan(ScanRequest(local_dir=str(path), out_dir=str(tmp / "out"),
                                preset="standard", options=opts,
                                json_objects=json_objects or [], snapshot=False))


class KeyPathClassificationTests(unittest.TestCase):
    def test_json_key_paths_and_classification(self):
        d = Path(tempfile.mkdtemp(prefix="bs-json-"))
        (d / "config.json").write_text(json.dumps({
            "apiKey": ANALYZER_SECRET,
            "publicConfig": {"stripeKey": ANALYZER_PUBLIC},
            "featureFlags": {"newCheckout": True, "legacySearch": False},
            "roles": ["ROLE_USER", "ROLE_ADMIN"],
            "note": "<img src=x onerror=alert(1)>"
        }), encoding="utf-8")
        res = _scan_local(d)
        findings = res["report_data"]["findings"]
        by_key = {(f["type"], f["key_path"]): f for f in findings}
        self.assertEqual(by_key[("stripe_secret_key", "$.apiKey")]["classification"], "likely_secret")
        self.assertEqual(by_key[("stripe_publishable_key", "$.publicConfig.stripeKey")]["classification"],
                         "intended_public")
        self.assertIn(("feature_flag", "$.featureFlags.newCheckout"), by_key)
        self.assertIn(("feature_flag", "$.featureFlags.legacySearch"), by_key)
        self.assertEqual(by_key[("feature_flag", "$.featureFlags.newCheckout")]["masked_value"], "…………")
        self.assertIn(("role_permission", "$.roles[0]"), by_key)
        self.assertIn(("role_permission", "$.roles[1]"), by_key)
        # Raw value is never in findings.json / ui_data.json by default.
        for name in ("findings.json", "ui_data.json", "report.html", "summary.md"):
            text = (Path(res["out_dir"]) / name).read_text(encoding="utf-8")
            self.assertNotIn(ANALYZER_SECRET, text, name)

    def test_headers_and_sibling_keys_do_not_cause_false_credentials(self):
        d = Path(tempfile.mkdtemp(prefix="bs-js-"))
        (d / "app.js").write_text(
            'const headers = { "Content-Type": "application/json", "X-CSRF-Token": csrf };\n'
            'fetch("/api/items", { method: "POST", headers: headers, body: JSON.stringify({a: 1}) });\n'
            'const jwtSigningSecret = "corpus_jwt_signing_9f8e7d6c5b4a3210fedcba98";\n'
            'const publicClientId = "' + OAUTH_CLIENT_ID + '";\n'
            'const decoded = atob("' + ANALYZER_BASE64_BLOB + '");\n',
            encoding="utf-8")
        res = _scan_local(d)
        findings = res["report_data"]["findings"]
        types = [f["type"] for f in findings]
        self.assertNotIn("hardcoded_credential", types)
        jwt = [f for f in findings if f["type"] == "jwt_signing_secret"]
        self.assertEqual(len(jwt), 1)
        self.assertEqual(jwt[0]["classification"], "likely_secret")
        self.assertEqual(jwt[0]["masked_value"], "corp…ba98")
        pub = [f for f in findings if f["type"] == "public_oauth_client_id"]
        self.assertEqual(len(pub), 1)
        self.assertEqual(pub[0]["fingerprint"],
                         hashlib.sha256(OAUTH_CLIENT_ID.encode()).hexdigest())
        # Base64-decoded secret is reported once, not as a separate raw-encoding duplicate.
        stripe = [f for f in findings if f["type"] == "stripe_secret_key"]
        self.assertEqual(len(stripe), 1)
        self.assertEqual(stripe[0]["origin"], "base64")
        self.assertEqual(stripe[0]["classification"], "likely_secret")


class CustomRuleScanTests(unittest.TestCase):
    def test_custom_rule_matches_and_is_marked_custom(self):
        d = Path(tempfile.mkdtemp(prefix="bs-rules-"))
        (d / "custom.js").write_text('const ticket = "TICKET-4242";\n', encoding="utf-8")
        rules = {"rules": [{"type": "internal_ticket", "pattern": r"TICKET-[0-9]{4}",
                            "classification": "review", "severity": "low", "confidence": 0.4,
                            "rationale": "Custom ticket identifier."}]}
        res = _scan_local(d, json_objects=[rules])
        hits = [f for f in res["report_data"]["findings"] if f["type"] == "internal_ticket"]
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]["custom"])
        self.assertEqual(hits[0]["classification"], "review")
        self.assertEqual(hits[0]["masked_value"], "TI…42")
        self.assertEqual(res["report_data"]["rule_errors"], [])

    def test_invalid_custom_rule_reports_error_and_scan_still_completes(self):
        d = Path(tempfile.mkdtemp(prefix="bs-rules-bad-"))
        (d / "custom.js").write_text('const x = "hello";\n', encoding="utf-8")
        rules = {"rules": [{"type": "bad[type", "pattern": "(", "classification": "review",
                            "severity": "low", "confidence": 0.5, "rationale": "invalid"}]}
        res = _scan_local(d, json_objects=[rules])
        self.assertEqual(res["status"], "done")
        self.assertTrue(any("invalid type" in e for e in res["report_data"]["rule_errors"]))
        self.assertFalse(any(f["type"] == "bad[type" for f in res["report_data"]["findings"]))


class CorpusEvaluationTests(unittest.TestCase):
    def test_synthetic_corpus_precision_recall_f1(self):
        from tools.evaluate_corpus import evaluate
        report = evaluate(Path(__file__).resolve().parents[1] / "corpus")
        self.assertEqual(report["fp"], 0)
        self.assertEqual(report["fn"], 0)
        self.assertEqual(report["decoy_hits"], 0)
        self.assertEqual(report["expected"], 28)
        self.assertEqual(report["actual"], 28)
        self.assertEqual(report["precision"], 1.0)
        self.assertEqual(report["recall"], 1.0)
        self.assertEqual(report["f1"], 1.0)
        self.assertEqual(report["endpoint_matched"], 7)
        self.assertEqual(report["endpoint_expected"], 7)

    def test_deterministic_repeat_evaluation(self):
        from tools.evaluate_corpus import evaluate
        corpus = Path(__file__).resolve().parents[1] / "corpus"
        a = evaluate(corpus)
        b = evaluate(corpus)
        for k in ("tp", "fp", "fn", "precision", "recall", "f1", "endpoint_matched"):
            self.assertEqual(a[k], b[k], k)


if __name__ == "__main__":
    unittest.main()
