"""Snapshot and imported-findings diffing."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .analyze.engine import analyze_snapshot
from .analyze.rules import CustomRule
from .collect.snapshot import load_snapshot_manifest
from .models import AnalysisResult, Asset


def _js_urls(assets: List[Asset]) -> Set[str]:
    return {a.url for a in assets if a.kind == "js" and a.status in ("fetched", "inline") and not a.inline}


def _js_hashes(assets: List[Asset]) -> Dict[str, str]:
    return {a.url: a.sha256 for a in assets if a.kind == "js" and a.status in ("fetched", "inline") and not a.inline}


def _endpoint_key(e: Dict[str, Any]) -> str:
    method = str(e.get("method", "") or "")
    ep = str(e.get("endpoint", "") or "")
    gql = str(e.get("graphql_operation", "") or "")
    base = (method + " " + ep).strip()
    return base + (" [graphql:" + gql + "]" if gql else "")


def _endpoint_set(eps: List[Any]) -> Set[str]:
    out: Set[str] = set()
    for e in eps:
        if isinstance(e, dict):
            out.add(_endpoint_key(e))
        else:
            out.add(_endpoint_key({"method": e.method, "endpoint": e.endpoint, "graphql_operation": e.graphql_operation}))
    return out


def _flag_keys(analysis: AnalysisResult) -> Set[str]:
    # Feature-flag boolean values share a fingerprint ("true"/"false"), so
    # include the key path (or source) to track each flag occurrence.
    return {
        "%s:%s" % (f.fingerprint, f.key_path or f.source)
        for f in analysis.findings if f.type == "feature_flag"
    }


def _finish(diff: Dict[str, Any]) -> Dict[str, Any]:
    counts = {
        "js_files_added": len(diff["js_files"]["added"]),
        "js_files_removed": len(diff["js_files"]["removed"]),
        "js_files_changed": len(diff["js_files"].get("changed", [])),
        "endpoints_added": len(diff["endpoints"]["added"]),
        "endpoints_removed": len(diff["endpoints"]["removed"]),
        "findings_added": len(diff["findings"]["added"]),
        "findings_removed": len(diff["findings"]["removed"]),
        "flags_added": len(diff["flags"]["added"]),
        "flags_removed": len(diff["flags"]["removed"]),
        "hosts_added": len(diff["hosts"]["added"]),
        "hosts_removed": len(diff["hosts"]["removed"]),
    }
    diff["counts"] = counts
    changed = sum(1 for k, v in counts.items() if k != "js_files_changed" and v)
    if not changed and not counts["js_files_changed"]:
        diff["summary"] = "No changes detected."
    else:
        parts = []
        for label, key in (("new JS file(s)", "js_files_added"), ("removed JS file(s)", "js_files_removed"),
                           ("changed JS file(s)", "js_files_changed"), ("new endpoint(s)", "endpoints_added"),
                           ("removed endpoint(s)", "endpoints_removed"), ("new finding(s)", "findings_added"),
                           ("removed finding(s)", "findings_removed"), ("new flag(s)", "flags_added"),
                           ("removed flag(s)", "flags_removed"), ("new host(s)", "hosts_added"),
                           ("removed host(s)", "hosts_removed")):
            if counts[key]:
                parts.append("%d %s" % (counts[key], label))
        diff["summary"] = ", ".join(parts) + "."
    return diff


def compute_diff(current_assets: List[Asset], current: AnalysisResult,
                 previous_assets: Optional[List[Asset]], previous: Optional[AnalysisResult],
                 previous_label: str = "") -> Dict[str, Any]:
    cur_js = _js_urls(current_assets)
    prev_js = _js_urls(previous_assets or [])
    cur_h = _js_hashes(current_assets)
    prev_h = _js_hashes(previous_assets or [])
    changed = []
    for url in sorted(cur_js & prev_js):
        if cur_h.get(url) != prev_h.get(url):
            changed.append({"url": url, "previous_sha256": prev_h.get(url, ""), "current_sha256": cur_h.get(url, "")})
    cur_eps = _endpoint_set(current.endpoints)
    prev_eps = _endpoint_set(previous.endpoints if previous else [])
    cur_fps = {f.fingerprint for f in current.findings}
    prev_fps = {f.fingerprint for f in (previous.findings if previous else [])}
    cur_flags = _flag_keys(current)
    prev_flags = _flag_keys(previous) if previous else set()
    cur_hosts = set(current.referenced_hosts)
    prev_hosts = set(previous.referenced_hosts if previous else [])
    diff = {
        "available": True,
        "previous_label": previous_label,
        "js_files": {
            "added": sorted(cur_js - prev_js),
            "removed": sorted(prev_js - cur_js),
            "changed": changed,
        },
        "endpoints": {"added": sorted(cur_eps - prev_eps), "removed": sorted(prev_eps - cur_eps)},
        "findings": {"added": sorted(cur_fps - prev_fps), "removed": sorted(prev_fps - cur_fps)},
        "flags": {"added": sorted(cur_flags - prev_flags), "removed": sorted(prev_flags - cur_flags)},
        "hosts": {"added": sorted(cur_hosts - prev_hosts), "removed": sorted(prev_hosts - cur_hosts)},
    }
    return _finish(diff)


def diff_from_import(current: AnalysisResult, imported: Dict[str, Any]) -> Dict[str, Any]:
    cur_eps = _endpoint_set(current.endpoints)
    prev_eps = _endpoint_set(imported.get("endpoints", []))
    cur_fps = {f.fingerprint for f in current.findings}
    prev_fps = set(imported.get("fingerprints", []))
    diff = {
        "available": True,
        "previous_label": "imported findings.json",
        "js_files": {"added": [], "removed": [], "changed": []},
        "endpoints": {"added": sorted(cur_eps - prev_eps), "removed": sorted(prev_eps - cur_eps)},
        "findings": {"added": sorted(cur_fps - prev_fps), "removed": sorted(prev_fps - cur_fps)},
        "flags": {"added": [], "removed": []},
        "hosts": {"added": [], "removed": []},
    }
    return _finish(diff)


def resolve_previous_snapshot(path: str) -> Tuple[Path, Dict[str, Any]]:
    p = Path(path)
    manifest = load_snapshot_manifest(p)
    if (p / "snapshot" / "manifest.json").is_file():
        return p / "snapshot", manifest
    return p, manifest


def analyze_previous(path: str, custom_rules: Optional[List[CustomRule]] = None) -> Tuple[Path, Dict[str, Any], AnalysisResult]:
    snap_dir, manifest = resolve_previous_snapshot(path)
    analysis = analyze_snapshot(snap_dir, manifest, custom_rules=custom_rules)
    return snap_dir, manifest, analysis
