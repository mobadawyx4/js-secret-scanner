"""Tests for scope normalization, JSON input validation/limits and custom rules."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from bundlescope.analyze.rules import validate_custom_rules
from bundlescope.collect.inputs import (MAX_JSON_IMPORT_BYTES, detect_json_kind, load_json_file,
                                        load_json_text, merge_json_inputs, parse_findings_import,
                                        parse_har_obj, parse_scan_config_json, parse_seed_json,
                                        parse_suppressions_json)
from bundlescope.collect.scope import Scope
from bundlescope.pipeline import (PipelineError, ScanRequest, _load_json_objects, _resolve_scope,
                                  normalize_domain, seed_url_from_target)
from bundlescope.ui_server import _preview_scope_dict


class ScopeTests(unittest.TestCase):
    def test_domain_normalization(self):
        self.assertEqual(normalize_domain("https://App.Example.COM/path?x=1"), "app.example.com")
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertEqual(normalize_domain("  sub.example.co.uk  "), "sub.example.co.uk")
        self.assertEqual(normalize_domain(""), "")
        self.assertEqual(seed_url_from_target("example.com/a?b=1#frag"), "https://example.com/a?b=1")
        # Non-http schemes are not valid seeds.
        self.assertEqual(seed_url_from_target("ftp://example.com/file"), "")

    def test_exact_host_default_and_subdomain_opt_in(self):
        exact = Scope.from_hosts(["example.com"])
        self.assertTrue(exact.matches("https://example.com/a"))
        self.assertTrue(exact.matches("http://EXAMPLE.COM:8080/a"))
        self.assertFalse(exact.matches("https://api.example.com/a"))
        self.assertFalse(exact.matches("https://notexample.com/a"))
        self.assertFalse(exact.matches("https://example.com.evil.test/a"))
        self.assertFalse(exact.to_dict()["include_subdomains"])

        wide = Scope.from_hosts(["example.com"], include_subdomains=True)
        self.assertTrue(wide.matches("https://example.com/a"))
        self.assertTrue(wide.matches("https://api.example.com/a"))
        self.assertTrue(wide.matches("https://a.b.example.com/a"))
        self.assertFalse(wide.matches("https://evil-example.com/a"))
        self.assertTrue(wide.to_dict()["include_subdomains"])

    def test_wildcard_port_and_invalid_hosts(self):
        sc = Scope.from_hosts(["*.example.com", "127.0.0.1:8443"])
        self.assertTrue(sc.matches("https://api.example.com/x"))
        self.assertFalse(sc.matches("https://example.com/x"))
        self.assertTrue(sc.matches("http://127.0.0.1:8443/x"))
        self.assertFalse(sc.matches("http://127.0.0.1:9999/x"))
        with self.assertRaises(ValueError):
            Scope.from_hosts(["bad host"])
        with self.assertRaises(ValueError):
            Scope.from_hosts(["exa mple.com"])
        sfile = Path(tempfile.mkdtemp()) / "scope.txt"
        sfile.write_text("# comment\n\nexample.com\napi.example.org:8443\n", encoding="utf-8")
        parsed = Scope.from_file(str(sfile))
        self.assertEqual(parsed.hosts(), ["example.com", "api.example.org"])

    def test_auto_scope_preview_off_by_default_and_explicit_opt_in(self):
        scope, domain, seeds, errors = _preview_scope_dict({"target": "https://App.Example.COM/path?x=1"})
        self.assertEqual(errors, [])
        self.assertEqual(domain, "app.example.com")
        self.assertFalse(scope.to_dict()["include_subdomains"])
        self.assertEqual(scope.to_dict()["hosts"], ["app.example.com"])
        self.assertFalse(scope.matches("https://api.app.example.com/"))
        self.assertEqual(seeds, ["https://App.Example.COM/path?x=1"])
        scope2, _, _, _ = _preview_scope_dict({"target": "app.example.com", "include_subdomains": True})
        self.assertTrue(scope2.matches("https://api.app.example.com/"))
        self.assertIn("(+subdomains)", scope2.to_dict()["effective_hosts"][0])
        sc3, _, _, errs3 = _preview_scope_dict({"target": "not a valid host!"})
        self.assertIsNone(sc3)
        self.assertTrue(errs3)

    def test_scope_json_merge_and_subdomain_flag(self):
        tmp = Path(tempfile.mkdtemp())
        p = tmp / "scope.json"
        p.write_text(json.dumps({"hosts": ["example.com", "*.example.org", "api.example.net:8443"],
                                 "include_subdomains": True}), encoding="utf-8")
        req = ScanRequest(json_files=[str(p)])
        merged = {"seeds": [], "scope_hosts": [], "config": {}, "custom_rules": [], "rule_errors": [],
                  "suppressions": [], "import_errors": [], "har_bundle_urls": [], "preloaded": [],
                  "findings_import": None, "kinds": [], "scope_include_subdomains": None}
        _load_json_objects(req, merged)
        self.assertEqual(merged["scope_include_subdomains"], True)
        scope, seeds, _, errors = _resolve_scope(req, merged)
        self.assertEqual(errors, [])
        self.assertTrue(scope.matches("https://api.example.com/x"))
        self.assertTrue(scope.matches("https://sub.example.org/x"))
        self.assertTrue(scope.matches("https://api.example.net:8443/x"))
        self.assertFalse(scope.matches("https://api.example.net:9443/x"))
        # The flag is not treated as an invalid host entry.
        self.assertTrue(any(h.startswith("example.com") for h in scope.describe()))


class JsonInputTests(unittest.TestCase):
    def test_kind_detection(self):
        self.assertEqual(detect_json_kind({"hosts": ["example.com"]}), "scope")
        self.assertEqual(detect_json_kind(["https://example.com"]), "seed_urls")
        self.assertEqual(detect_json_kind({"urls": ["https://example.com"]}), "seed_urls")
        self.assertEqual(detect_json_kind({"rules": []}), "custom_rules")
        self.assertEqual(detect_json_kind({"suppressions": []}), "suppressions")
        self.assertEqual(detect_json_kind({"log": {"entries": []}}), "har")
        self.assertEqual(detect_json_kind({"findings": [], "schema_version": 1}), "findings")
        self.assertEqual(detect_json_kind({"target": "example.com", "depth": 1}), "scan_config")
        self.assertEqual(detect_json_kind({"unrelated": True}), "unknown")

    def test_scan_config_validation(self):
        cfg, errors = parse_scan_config_json({
            "preset": "deep", "depth": 2, "max_files": 10, "rate": 5, "timeout": 3,
            "include_subdomains": False, "unknown_key": 1, "max_pages": True,
            "seeds": ["https://example.com", "ftp://bad.example"]})
        self.assertEqual(cfg["preset"], "deep")
        self.assertEqual(cfg["depth"], 2)
        self.assertTrue(any("Unknown scan config key" in e for e in errors))
        self.assertTrue(any("max_pages must be a number" in e for e in errors))
        self.assertTrue(any("Invalid seed URL" in e for e in errors))
        self.assertNotIn("unknown_key", cfg)
        _, errors2 = parse_scan_config_json({"rate": 10000, "depth": 99, "preset": "extreme"})
        self.assertEqual(len([e for e in errors2 if "rate" in e or "depth" in e or "preset" in e]), 3)

    def test_seed_har_suppressions_and_findings_validation(self):
        self.assertEqual(parse_seed_json({"urls": ["https://example.com/a#frag"]}),
                         ["https://example.com/a"])
        with self.assertRaises(ValueError):
            parse_seed_json(["notaurl"])
        har = parse_har_obj({"log": {"entries": [
            {"request": {"url": "https://example.com/app.js#x"},
             "response": {"content": {"mimeType": "application/javascript", "text": "var a=1;"}}},
            {"request": {"url": "https://example.com/data.json"},
             "response": {"content": {"mimeType": "application/json", "text": "{}"}}},
            {"request": {"url": "https://example.com/logo.png"},
             "response": {"content": {"mimeType": "image/png", "text": "x"}}}]}})
        self.assertEqual(len(har["bundle_urls"]), 2)
        self.assertEqual(len(har["preloaded"]), 2)
        self.assertEqual(har["preloaded"][0]["url"], "https://example.com/app.js")
        bad_har = parse_har_obj({"not_log": {}})
        self.assertTrue(bad_har["errors"])
        entries, errs = parse_suppressions_json({"suppressions": [
            {"fingerprint": "a" * 64}, {"rule": "stripe_secret_key", "path": "https://example.com/*"},
            {"fingerprint": "short"}, {"rule": "x"}]})
        self.assertEqual(len(entries), 2)
        self.assertEqual(len(errs), 2)
        imp = parse_findings_import({"findings": [{"fingerprint": "B" * 64}],
                                     "endpoints": [{"method": "GET", "endpoint": "/x"}]})
        self.assertEqual(imp["fingerprints"], ["b" * 64])
        self.assertEqual(imp["endpoints"][0]["endpoint"], "/x")
        with self.assertRaises(ValueError):
            parse_findings_import({"nope": []})

    def test_json_size_and_depth_limits(self):
        with self.assertRaises(ValueError):
            load_json_text('{"a": ' + "[".join(["1"] * 70) + "]" * 70 + "}")
        deep = {"a": {}}
        cur = deep["a"]
        for _ in range(70):
            cur["a"] = {}
            cur = cur["a"]
        with self.assertRaises(ValueError):
            load_json_text(json.dumps(deep))
        tmp = Path(tempfile.mkdtemp()) / "big.json"
        tmp.write_bytes(b"{" + b" " * MAX_JSON_IMPORT_BYTES + b"}")
        with self.assertRaises(ValueError) as ctx:
            load_json_file(str(tmp))
        self.assertIn("size limit", str(ctx.exception))
        malformed = Path(tempfile.mkdtemp()) / "bad.json"
        malformed.write_text("{bad", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_json_file(str(malformed))

    def test_merge_json_inputs_reports_errors_without_crashing(self):
        tmp = Path(tempfile.mkdtemp())
        bad = tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        unknown = tmp / "unknown.json"
        unknown.write_text('{"unrelated": 1}', encoding="utf-8")
        rules = tmp / "rules.json"
        rules.write_text(json.dumps({"rules": [{"type": "bad[type", "pattern": "(", "classification": "review",
                                                "severity": "low", "confidence": 0.5, "rationale": "x"}]}),
                          encoding="utf-8")
        merged = merge_json_inputs([str(bad), str(unknown), str(rules)])
        kinds = [k["kind"] for k in merged["kinds"]]
        self.assertIn("unknown", kinds)
        self.assertEqual(len(merged["rule_errors"]), 1)
        self.assertTrue(any("unrecognized JSON input type" in e for e in merged["import_errors"]))


class CustomRuleTests(unittest.TestCase):
    def test_valid_rule_compiles_as_data_pattern(self):
        rules, errors = validate_custom_rules({"rules": [{
            "type": "internal_ticket", "pattern": r"TICKET-[0-9]{4}",
            "classification": "review", "severity": "low", "confidence": 0.4,
            "rationale": "custom ticket pattern"}]})
        self.assertEqual(errors, [])
        self.assertEqual(len(rules), 1)
        self.assertTrue(rules[0].pattern.search("TICKET-1234"))  # regex data only, never eval'd

    def test_invalid_rules_are_reported_not_executed(self):
        payload = {"rules": [
            {"type": "ok_type", "pattern": "__import__('os').system('id')", "classification": "review",
             "severity": "low", "confidence": 0.5, "rationale": "literal regex text"},
            {"type": "bad[type", "pattern": "(", "classification": "review", "severity": "low",
             "confidence": 0.5, "rationale": "bad"},
            {"type": "bad_regex", "pattern": "(", "classification": "review", "severity": "low",
             "confidence": 0.5, "rationale": "bad"},
            {"type": "bad_class", "pattern": "x", "classification": "nope", "severity": "low",
             "confidence": 0.5, "rationale": "bad"},
            {"type": "bad_conf", "pattern": "x", "classification": "review", "severity": "low",
             "confidence": 5, "rationale": "bad"}]}
        rules, errors = validate_custom_rules(payload)
        # The first rule is accepted as an inert compiled regular expression (no execution).
        self.assertEqual(len(rules), 1)
        self.assertIsNone(rules[0].pattern.search("anything harmless"))
        self.assertEqual(len(errors), 4)
        self.assertTrue(any("type" in e for e in errors))
        self.assertTrue(any("compile" in e for e in errors))
        many = {"rules": [{"type": "t", "pattern": "x", "classification": "review",
                           "severity": "low", "confidence": 0.5, "rationale": "r"}] * 201}
        rules2, errors2 = validate_custom_rules(many)
        self.assertEqual(len(rules2), 200)
        self.assertTrue(any("capped at 200" in e for e in errors2))


if __name__ == "__main__":
    unittest.main()
