#!/usr/bin/env python3
"""Evaluate js-secret-scanner finding extraction against the synthetic corpus labels."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bundlescope.pipeline import ScanRequest, options_for_preset, run_scan  # noqa: E402
from tests.support.synthetic import materialize_text, materialize_tree  # noqa: E402


def _norm_source(source: str) -> str:
    s = (source or "").replace("\\", "/")
    if s.startswith("local://"):
        s = s[len("local://"):]
    return s.lstrip("/")


def _source_matches(actual_source: str, expected_file: str) -> bool:
    a = _norm_source(actual_source)
    e = _norm_source(expected_file)
    return a == e or a.endswith("/" + e) or e.endswith("/" + a) or Path(a).name == Path(e).name


def evaluate(corpus_dir: Path, out_dir: str = "", preset: str = "standard") -> Dict[str, Any]:
    labels = json.loads(materialize_text(
        (corpus_dir / "labels.json").read_text(encoding="utf-8")))
    expected: List[Dict[str, Any]] = labels.get("expected_findings", [])
    src_ctx = tempfile.TemporaryDirectory(prefix="bundlescope-corpus-src-")
    tmp_ctx = None
    if not out_dir:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="bundlescope-corpus-")
        out_dir = str(Path(tmp_ctx.name) / "out")
    opts = options_for_preset(preset)
    opts.update({"rate": 1000, "timeout": 5, "retries": 0, "depth": 2, "max_pages": 5, "max_files": 500})
    js_src = materialize_tree(corpus_dir / "js", Path(src_ctx.name) / "js")
    req = ScanRequest(local_dir=str(js_src), out_dir=out_dir, preset=preset, options=opts, snapshot=False)
    result = run_scan(req)
    findings = result["report_data"].get("findings", [])
    actual = [f for f in findings if isinstance(f, dict)]
    used = set()
    tp = 0
    missed: List[Dict[str, Any]] = []
    for exp in expected:
        match_idx = None
        for i, act in enumerate(actual):
            if i in used:
                continue
            if act.get("fingerprint") != exp.get("fingerprint"):
                continue
            if act.get("type") != exp.get("type"):
                continue
            if exp.get("classification") and act.get("classification") != exp.get("classification"):
                continue
            if exp.get("file") and not _source_matches(act.get("source", ""), exp["file"]):
                continue
            if exp.get("key_path") and act.get("key_path") != exp["key_path"]:
                continue
            match_idx = i
            break
        if match_idx is None:
            missed.append(exp)
        else:
            used.add(match_idx)
            tp += 1
    false_positives = []
    for i, act in enumerate(actual):
        if i not in used:
            false_positives.append({
                "type": act.get("type"), "classification": act.get("classification"),
                "source": act.get("source"), "line": act.get("line"),
                "masked_value": act.get("masked_value"), "key_path": act.get("key_path"),
            })
    fp = len(false_positives)
    fn = len(missed)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # Decoy values must never appear as findings.
    decoys = set(labels.get("decoys", []))
    import hashlib
    decoy_fps = {hashlib.sha256(d.encode("utf-8")).hexdigest() for d in decoys}
    decoy_hits = [f for f in actual if f.get("fingerprint") in decoy_fps]

    # Endpoint recall (core identity + optional requested attributes).
    ep_expected = labels.get("expected_endpoints", [])
    eps = result["report_data"].get("endpoints", [])
    ep_used = set()
    ep_tp = 0
    ep_missed = []
    for exp in ep_expected:
        found = None
        for i, ep in enumerate(eps):
            if i in ep_used:
                continue
            if exp.get("method") is not None and (ep.get("method") or "") != (exp.get("method") or ""):
                continue
            if ep.get("endpoint") != exp.get("endpoint"):
                continue
            if exp.get("graphql_operation") is not None and ep.get("graphql_operation") != exp["graphql_operation"]:
                continue
            if exp.get("graphql_type") is not None and ep.get("graphql_type") != exp["graphql_type"]:
                continue
            if exp.get("graphql_variables") is not None and set(ep.get("graphql_variables") or []) != set(exp["graphql_variables"]):
                continue
            if exp.get("source_suffix") and not _norm_source(ep.get("source", "")).endswith(exp["source_suffix"]):
                continue
            if exp.get("query_params") and not set(exp["query_params"]).issubset(set(ep.get("query_params") or [])):
                continue
            if exp.get("body_params") and not set(exp["body_params"]).issubset(set(ep.get("body_params") or [])):
                continue
            found = i
            break
        if found is None:
            ep_missed.append(exp)
        else:
            ep_used.add(found)
            ep_tp += 1
    ep_recall = ep_tp / len(ep_expected) if ep_expected else 1.0
    report = {
        "corpus_dir": str(corpus_dir),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "expected": len(expected), "actual": len(actual),
        "missed": missed, "false_positives": false_positives, "decoy_hits": len(decoy_hits),
        "endpoint_expected": len(ep_expected), "endpoint_matched": ep_tp,
        "endpoint_recall": round(ep_recall, 4), "endpoint_missed": ep_missed,
    }
    if tmp_ctx is not None:
        tmp_ctx.cleanup()
    src_ctx.cleanup()
    return report


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=str(ROOT / "corpus"))
    ap.add_argument("--out", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    report = evaluate(Path(args.corpus), out_dir=args.out)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("js-secret-scanner corpus evaluation")
        print("  TP=%d FP=%d FN=%d" % (report["tp"], report["fp"], report["fn"]))
        print("  precision=%.4f recall=%.4f f1=%.4f" % (report["precision"], report["recall"], report["f1"]))
        print("  endpoints matched=%d/%d recall=%.4f" % (
            report["endpoint_matched"], report["endpoint_expected"], report["endpoint_recall"]))
        print("  decoy hits=%d" % report["decoy_hits"])
        if report["missed"]:
            print("  MISSED:")
            for m in report["missed"]:
                print("   -", m.get("id"), m.get("type"), m.get("file"))
        if report["false_positives"]:
            print("  FALSE POSITIVES:")
            for f in report["false_positives"]:
                print("   +", f.get("type"), f.get("classification"), f.get("source"), f.get("line"), f.get("masked_value"))
        if report["endpoint_missed"]:
            print("  ENDPOINT MISSED:")
            for m in report["endpoint_missed"]:
                print("   -", m)
    return 0 if (report["fp"] == 0 and report["fn"] == 0 and report["decoy_hits"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
