#!/usr/bin/env python3
"""Run the deterministic js-secret-scanner benchmark: synthetic corpus + local fixture site."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "tools"), str(ROOT / "tests" / "support")):
    if p not in sys.path:
        sys.path.insert(0, p)

from evaluate_corpus import evaluate  # noqa: E402
from fixture_server import (FIXTURE_DIR, FixtureSiteServer, OutOfScopeTrapServer,  # noqa: E402
                            start_server, stop_server)
from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan  # noqa: E402


def fixture_benchmark() -> Dict[str, Any]:
    expected = json.loads((FIXTURE_DIR / "expected_assets.json").read_text(encoding="utf-8"))
    trap = OutOfScopeTrapServer()
    trap_thread = start_server(trap)
    site = FixtureSiteServer(FIXTURE_DIR, "http://localhost:%d" % trap.server_address[1])
    site_thread = start_server(site)
    tmp = tempfile.TemporaryDirectory(prefix="bundlescope-bench-")
    try:
        opts = options_for_preset("deep")
        opts.update({"rate": 1000, "timeout": 5, "retries": 0, "depth": 2,
                     "max_files": 100, "max_pages": 20})
        started = time.monotonic()
        result = run_scan(ScanRequest(target="http://127.0.0.1:%d/" % site.server_address[1],
                                      out_dir=str(Path(tmp.name) / "out"),
                                      preset="deep", options=opts, snapshot=True))
        elapsed = time.monotonic() - started
        data = result["report_data"]
        requested_paths = sorted({r["path"] for r in site.requests})
        missing_pages = [p for p in expected["in_scope_pages"] if p not in requested_paths]
        missing_js = [p for p in expected["in_scope_js"] if not p.startswith("/#") and p not in requested_paths]
        missing_maps = [p for p in expected["in_scope_maps"] if p not in requested_paths]
        missing_json = [p for p in expected["in_scope_json"] if not p.startswith("/#") and p not in requested_paths]
        stored_urls = {a.get("url", "") for a in data.get("assets", [])}
        stored_blob_urls = set()
        for a in data.get("assets", []):
            u = a.get("url", "")
            # Local fixture URLs are absolute; compare by path below.
            stored_blob_urls.add(u)
        oos_hits = []
        for marker in expected["out_of_scope_markers"]:
            if marker in requested_paths:
                oos_hits.append(marker)
        trap_hits = [r["path"] for r in trap.requests]
        found_types = sorted({f["type"] for f in data["findings"]})
        expected_types = sorted(expected["expected_finding_types"])
        summary = data["summary"]
        return {
            "elapsed_seconds": round(elapsed, 3),
            "pages": summary.get("pages", 0), "js_files": summary.get("js_files", 0),
            "maps": summary.get("maps", 0), "json_files": summary.get("json_files", 0),
            "manifests": summary.get("manifests", 0),
            "findings": summary.get("finding_count", 0),
            "endpoints": summary.get("endpoint_count", 0),
            "skipped_out_of_scope": summary.get("skipped_out_of_scope", 0),
            "missing_in_scope_pages": missing_pages,
            "missing_in_scope_js": missing_js,
            "missing_in_scope_maps": missing_maps,
            "missing_in_scope_json": missing_json,
            "out_of_scope_requests": oos_hits,
            "trap_requests": trap_hits,
            "missing_finding_types": sorted(set(expected_types) - set(found_types)),
            "extra_finding_types": sorted(set(found_types) - set(expected_types)),
            "stored_assets": len(data.get("assets", [])),
            "complete": not (missing_pages or missing_js or missing_maps or missing_json or
                             oos_hits or trap_hits or (set(expected_types) - set(found_types))),
        }
    finally:
        tmp.cleanup()
        stop_server(site, site_thread)
        stop_server(trap, trap_thread)


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=str(ROOT / "corpus"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    corpus_report = evaluate(Path(args.corpus))
    corpus_report = {k: corpus_report[k] for k in (
        "tp", "fp", "fn", "precision", "recall", "f1", "expected", "actual",
        "decoy_hits", "endpoint_expected", "endpoint_matched", "endpoint_recall")}
    fixture = fixture_benchmark()
    report = {"corpus": corpus_report, "fixture": fixture}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("js-secret-scanner benchmark")
        print("  Corpus: TP=%d FP=%d FN=%d precision=%.4f recall=%.4f f1=%.4f decoys=%d" % (
            corpus_report["tp"], corpus_report["fp"], corpus_report["fn"],
            corpus_report["precision"], corpus_report["recall"], corpus_report["f1"],
            corpus_report["decoy_hits"]))
        print("  Endpoints: %d/%d recall=%.4f" % (
            corpus_report["endpoint_matched"], corpus_report["endpoint_expected"],
            corpus_report["endpoint_recall"]))
        print("  Fixture: complete=%s pages=%d js=%d maps=%d json=%d findings=%d endpoints=%d oos_requests=%d trap_requests=%d elapsed=%.3fs" % (
            fixture["complete"], fixture["pages"], fixture["js_files"], fixture["maps"],
            fixture["json_files"], fixture["findings"], fixture["endpoints"],
            len(fixture["out_of_scope_requests"]), len(fixture["trap_requests"]),
            fixture["elapsed_seconds"]))
        if not fixture["complete"]:
            print("  Fixture problems:", json.dumps({k: fixture[k] for k in (
                "missing_in_scope_pages", "missing_in_scope_js", "missing_in_scope_maps",
                "missing_in_scope_json", "out_of_scope_requests", "trap_requests",
                "missing_finding_types", "extra_finding_types")}, indent=2))
    ok = (corpus_report["fp"] == 0 and corpus_report["fn"] == 0 and corpus_report["decoy_hits"] == 0
          and fixture["complete"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
