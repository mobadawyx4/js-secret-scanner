"""Suppression/note persistence and suppression-matching tests."""
from __future__ import annotations
from tests.support.synthetic import RESCAN_SECRET

import json
import tempfile
import unittest
from pathlib import Path

from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan
from bundlescope.store import StateStore, apply_suppressions_to_dicts, suppression_matches


class SuppressionMatchingTests(unittest.TestCase):
    def test_fingerprint_and_rule_path_matching(self):
        finding = {"fingerprint": "a" * 64, "type": "stripe_secret_key",
                   "source": "https://app.example.com/static/js/app.js"}
        self.assertTrue(suppression_matches({"fingerprint": "a" * 64}, finding))
        self.assertFalse(suppression_matches({"fingerprint": "b" * 64}, finding))
        self.assertTrue(suppression_matches(
            {"rule": "stripe_secret_key", "path": "https://app.example.com/static/js/app.js"}, finding))
        self.assertTrue(suppression_matches(
            {"rule": "stripe_secret_key", "path": "*/static/js/*.js"}, finding))
        self.assertFalse(suppression_matches(
            {"rule": "webhook_signing_secret", "path": "*/static/js/*.js"}, finding))
        self.assertFalse(suppression_matches(
            {"rule": "stripe_secret_key", "path": "*/admin/*.js"}, finding))
        findings = [finding, {"fingerprint": "c" * 64, "type": "review", "source": "x"}]
        apply_suppressions_to_dicts(findings, [{"rule": "stripe_secret_key", "path": "*app.js"}])
        self.assertTrue(findings[0]["suppressed"])
        self.assertFalse(findings[1]["suppressed"])

    def test_state_store_persists_suppressions_and_notes(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-state-"))
        st = StateStore(tmp / "state")
        finding = {"fingerprint": "f" * 64, "type": "stripe_secret_key",
                   "source": "https://app.example.com/app.js"}
        st.add_false_positive("app.example.com", finding)
        st.add_false_positive("app.example.com", finding)  # idempotent
        st.add_false_positive("app.example.com", finding, rule_path=True)
        entries = st.load_suppressions("app.example.com")
        self.assertEqual(len(entries), 2)
        self.assertIn({"fingerprint": "f" * 64, "rule": "stripe_secret_key"}, entries)
        self.assertIn({"rule": "stripe_secret_key", "path": "https://app.example.com/app.js"}, entries)
        # Reloading from disk (new instance) keeps entries per domain.
        st2 = StateStore(tmp / "state")
        self.assertEqual(len(st2.load_suppressions("app.example.com")), 2)
        self.assertEqual(st2.load_suppressions("other.example.com"), [])
        st2.import_suppressions("imported.example.com", [{"fingerprint": "9" * 64}])
        self.assertEqual(st2.load_suppressions("imported.example.com"), [{"fingerprint": "9" * 64}])
        st2.set_note("app.example.com", finding["fingerprint"], "confirmed test key")
        notes = StateStore(tmp / "state").load_notes("app.example.com")
        self.assertEqual(notes[finding["fingerprint"]], "confirmed test key")
        st2.set_note("app.example.com", finding["fingerprint"], "")
        self.assertEqual(StateStore(tmp / "state").load_notes("app.example.com"), {})
        st2.remove_suppression("app.example.com", finding)
        self.assertEqual(StateStore(tmp / "state").load_suppressions("app.example.com"), [])


class RescanSuppressionTests(unittest.TestCase):
    def test_suppressions_persist_across_rescans(self):
        tmp = Path(tempfile.mkdtemp(prefix="bs-rescan-"))
        src = tmp / "src"
        src.mkdir()
        (src / "app.js").write_text(
            'const apiKey = "%s";\n' % RESCAN_SECRET +
            'const endpoint = "/api/rescan";\n', encoding="utf-8")
        state = StateStore(tmp / "state")
        opts = options_for_preset("standard")
        opts.update({"rate": 1000, "timeout": 5, "retries": 0})

        def scan(tag, json_objects=None):
            return run_scan(ScanRequest(local_dir=str(src), out_dir=str(tmp / tag),
                                        preset="standard", options=opts, state=state,
                                        json_objects=json_objects or [], snapshot=False))

        first = scan("run1")
        secret = [f for f in first["report_data"]["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertFalse(secret["suppressed"])
        fp = secret["fingerprint"]
        state.add_false_positive("local", secret)
        second = scan("run2")
        secret2 = [f for f in second["report_data"]["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertTrue(secret2["suppressed"])
        self.assertEqual(second["report_data"]["run"]["suppressed_count"], 1)
        # Imported suppression JSON is persisted per-domain and applies too.
        state.remove_suppression("local", secret2)
        third = scan("run3", json_objects=[{"suppressions": [{"fingerprint": fp}]}])
        secret3 = [f for f in third["report_data"]["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertTrue(secret3["suppressed"])
        self.assertTrue(any(s.get("fingerprint") == fp for s in state.load_suppressions("local")))
        # Rule+path suppression also applies across rescans.
        state.save_suppressions("local", [{"rule": "stripe_secret_key", "path": "local://app.js"}])
        fourth = scan("run4")
        secret4 = [f for f in fourth["report_data"]["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertTrue(secret4["suppressed"])
        # Removing the suppression restores it on a later rescan.
        state.remove_suppression("local", secret4)
        fifth = scan("run5")
        secret5 = [f for f in fifth["report_data"]["findings"] if f["type"] == "stripe_secret_key"][0]
        self.assertFalse(secret5["suppressed"])


if __name__ == "__main__":
    unittest.main()
