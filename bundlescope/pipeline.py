"""End-to-end scan pipeline shared by the CLI and the local UI."""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .analyze.engine import analyze_snapshot
from .analyze.rules import validate_custom_rules
from .collect.engine import CollectOptions, Collector
from .collect.http import load_header_file
from .collect.inputs import (detect_json_kind, is_http_url, load_json_file, merge_json_inputs,
                             parse_findings_import, parse_har_obj, parse_scan_config_json,
                             parse_seed_json, parse_suppressions_json, parse_url_list_file,
                             strip_url_fragment_keep_query)
from .collect.scope import Scope
from .collect.snapshot import Snapshot, load_snapshot_manifest
from .diff import analyze_previous, compute_diff, diff_from_import
from .models import Asset, sha256_hex, utc_now
from .reports import build_report_data, redacted_copy, write_reports
from .store import StateStore, apply_suppressions_to_dicts, safe_domain

PRESETS: Dict[str, Dict[str, Any]] = {
    "quick": {"depth": 0, "max_pages": 1, "max_files": 60, "rate": 2.0, "max_file_mb": 10, "max_total_mb": 100},
    "standard": {"depth": 2, "max_pages": 25, "max_files": 300, "rate": 1.0, "max_file_mb": 10, "max_total_mb": 250},
    "deep": {"depth": 4, "max_pages": 100, "max_files": 1000, "rate": 0.5, "max_file_mb": 15, "max_total_mb": 500},
}

DEFAULT_OPTIONS: Dict[str, Any] = {
    "preset": "standard",
    "depth": 2,
    "max_pages": 25,
    "max_files": 300,
    "rate": 1.0,
    "timeout": 20.0,
    "retries": 2,
    "max_file_mb": 10.0,
    "max_total_mb": 250.0,
    "include_subdomains": False,
    "show_secrets": False,
    "snapshot": True,
}


class PipelineError(Exception):
    pass


def normalize_domain(target: str) -> str:
    """Return a lowercase hostname for a URL or bare domain/URL-ish input."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        p = urlsplit(raw)
        host = (p.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    try:
        host = host.encode("idna").decode("ascii").lower()
    except Exception:
        return ""
    return host


def seed_url_from_target(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    if not is_http_url(raw):
        return ""
    return strip_url_fragment_keep_query(raw)


def options_for_preset(preset: Optional[str], base: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    name = preset or "standard"
    if name not in PRESETS:
        raise PipelineError("Unknown preset: %s" % preset)
    out = dict(DEFAULT_OPTIONS)
    out.update(PRESETS[name])
    out["preset"] = name
    for k, v in (base or {}).items():
        if v is not None:
            out[k] = v
    return out


@dataclass
class ScanRequest:
    target: str = ""
    scope_file: str = ""
    include_subdomains: bool = False
    extra_hosts: List[str] = field(default_factory=list)
    url_files: List[str] = field(default_factory=list)
    har_files: List[str] = field(default_factory=list)
    json_files: List[str] = field(default_factory=list)
    json_objects: List[Any] = field(default_factory=list)  # UI uploaded JSON (already parsed)
    local_dir: str = ""
    local_files: List[str] = field(default_factory=list)
    out_dir: str = ""
    preset: str = "standard"
    options: Dict[str, Any] = field(default_factory=dict)
    header_file: str = ""
    auth_headers: Dict[str, str] = field(default_factory=dict)
    diff_from: str = ""
    previous_findings_json: Any = None
    findings_import: Any = None
    show_secrets: bool = False
    snapshot: bool = True
    state: Optional[StateStore] = None
    run_id: str = ""
    progress: Optional[Callable[[Dict[str, Any]], None]] = None
    cancel_event: Any = None
    watch: bool = False
    open_browser: bool = False  # unused by pipeline; UI concern

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target, "preset": self.preset, "options": dict(self.options),
            "include_subdomains": bool(self.include_subdomains),
            "extra_hosts": list(self.extra_hosts), "show_secrets": bool(self.show_secrets),
            "snapshot": bool(self.snapshot), "out_dir": self.out_dir,
            "scope_file": self.scope_file, "url_files": list(self.url_files),
            "har_files": list(self.har_files), "json_files": list(self.json_files),
            "local_dir": self.local_dir, "diff_from": self.diff_from,
            "watch": bool(self.watch),
        }


def _load_json_objects(req: ScanRequest, out_merged: Dict[str, Any]) -> None:
    """Merge CLI --json-file paths and already-parsed UI JSON objects."""
    path_merged = merge_json_inputs(list(req.json_files)) if req.json_files else None
    if path_merged:
        for k in ("seeds", "scope_hosts", "har_bundle_urls", "preloaded", "custom_rules",
                  "rule_errors", "suppressions", "import_errors"):
            out_merged.setdefault(k, [])
            if isinstance(path_merged.get(k), list):
                out_merged[k].extend(path_merged[k])
        out_merged["config"].update(path_merged.get("config", {}))
        if path_merged.get("scope_include_subdomains") is not None:
            out_merged["scope_include_subdomains"] = path_merged["scope_include_subdomains"]
        if path_merged.get("findings_import") is not None:
            out_merged["findings_import"] = path_merged["findings_import"]
        out_merged.setdefault("kinds", []).extend(path_merged.get("kinds", []))
    for idx, obj in enumerate(req.json_objects or []):
        kind = detect_json_kind(obj)
        label = "uploaded JSON #%d" % (idx + 1)
        out_merged.setdefault("kinds", []).append({"path": label, "kind": kind})
        try:
            if kind == "scope":
                sc = Scope.from_json_obj(obj)
                out_merged.setdefault("scope_hosts", []).extend(sc.describe())
                if "include_subdomains" in obj:
                    out_merged["scope_include_subdomains"] = bool(obj["include_subdomains"])
            elif kind == "seed_urls":
                out_merged.setdefault("seeds", []).extend(parse_seed_json(obj))
            elif kind == "har":
                har = parse_har_obj(obj)
                out_merged.setdefault("har_bundle_urls", []).extend(har["bundle_urls"])
                out_merged.setdefault("preloaded", []).extend(har["preloaded"])
                out_merged.setdefault("import_errors", []).extend(
                    "%s: %s" % (label, e) for e in har.get("errors", []))
            elif kind == "scan_config":
                cfg, errs = parse_scan_config_json(obj)
                out_merged.setdefault("config", {}).update(cfg)
                out_merged.setdefault("import_errors", []).extend("%s: %s" % (label, e) for e in errs)
            elif kind == "custom_rules":
                rules, errs = validate_custom_rules(obj)
                out_merged.setdefault("custom_rules", []).extend(rules)
                out_merged.setdefault("rule_errors", []).extend("%s: %s" % (label, e) for e in errs)
            elif kind == "suppressions":
                sup, errs = parse_suppressions_json(obj)
                out_merged.setdefault("suppressions", []).extend(sup)
                out_merged.setdefault("import_errors", []).extend("%s: %s" % (label, e) for e in errs)
            elif kind == "findings":
                out_merged["findings_import"] = parse_findings_import(obj)
            else:
                out_merged.setdefault("import_errors", []).append("%s: unrecognized JSON input type" % label)
        except ValueError as exc:
            out_merged.setdefault("import_errors", []).append("%s: %s" % (label, exc))


def _load_har_files(paths: List[str]) -> Dict[str, Any]:
    merged = {"bundle_urls": [], "preloaded": [], "errors": []}
    for path in paths:
        try:
            obj = load_json_file(path)
        except (OSError, ValueError) as exc:
            merged["errors"].append("%s: %s" % (path, exc))
            continue
        har = parse_har_obj(obj)
        merged["bundle_urls"].extend(har["bundle_urls"])
        merged["preloaded"].extend(har["preloaded"])
        merged["errors"].extend("%s: %s" % (path, e) for e in har.get("errors", []))
    return merged


def _ingest_local(req: ScanRequest, snap: Snapshot) -> int:
    """Copy local files into a synthetic snapshot without any network access."""
    count = 0
    roots: List[Tuple[Path, str]] = []
    if req.local_dir:
        base = Path(req.local_dir).expanduser().resolve()
        if not base.is_dir():
            raise PipelineError("Local directory not found: %s" % req.local_dir)
        roots.append((base, ""))
    for lf in req.local_files:
        p = Path(lf).expanduser().resolve()
        if not p.is_file():
            raise PipelineError("Local file not found: %s" % lf)
        roots.append((p, "file"))
    for root, mode in roots:
        if mode == "file":
            files = [root]
            base = root.parent
        else:
            files = sorted(p for p in root.rglob("*") if p.is_file())
            base = root
        for p in files[:5000]:
            try:
                if p.stat().st_size > 50 * 1024 * 1024:
                    continue
                body = p.read_bytes()
            except OSError:
                continue
            rel = str(p.relative_to(base)).replace("\\", "/")
            ext = p.suffix.lower()
            if ext in (".js", ".mjs", ".cjs"):
                kind, ctype = "js", "application/javascript"
            elif ext == ".map":
                kind, ctype = "map", "application/json"
            elif ext == ".json" or ext == ".webmanifest":
                kind = "manifest" if "manifest" in p.name.lower() else "json"
                ctype = "application/json"
            elif ext in (".html", ".htm"):
                kind, ctype = "html", "text/html"
            else:
                continue
            digest = snap.write_blob(body)
            snap.add_asset(Asset(url="local://%s" % rel, final_url="local://%s" % rel, kind=kind,
                                 sha256=digest, size=len(body), status="inline",
                                 content_type=ctype, discovered_from=None, depth=0, inline=True))
            count += 1
    return count


def _resolve_scope(req: ScanRequest, merged: Dict[str, Any]) -> Tuple[Optional[Scope], List[str], List[str], List[str]]:
    errors: List[str] = []
    seeds: List[str] = []
    target = req.target.strip()
    host = normalize_domain(target) if target else ""
    target_seed = seed_url_from_target(target) if target else ""
    scope: Optional[Scope] = None
    include_sub = bool(req.include_subdomains)
    if merged.get("scope_include_subdomains") and not req.include_subdomains:
        # JSON scope include_subdomains is honored only if it was explicitly set
        # there; the CLI/UI toggle remains the default OFF for auto-scope.
        pass
    if req.scope_file:
        try:
            scope = Scope.from_file(req.scope_file, include_subdomains=include_sub)
        except OSError as exc:
            raise PipelineError("Cannot read scope file: %s" % exc)
        except ValueError as exc:
            raise PipelineError(str(exc))
    json_scope_hosts = [h for h in merged.get("scope_hosts", []) if isinstance(h, str)]
    if json_scope_hosts:
        if merged.get("scope_include_subdomains") is not None and not req.scope_file:
            include_sub = bool(merged["scope_include_subdomains"])
        try:
            json_scope = Scope.from_hosts(json_scope_hosts, include_subdomains=include_sub)
        except ValueError as exc:
            raise PipelineError(str(exc))
        if scope is None:
            scope = json_scope
        else:
            for r in json_scope.rules:
                scope.add_rule(r)

    extra = list(req.extra_hosts) + list(merged.get("config", {}).get("extra_hosts", []) or [])
    if host:
        try:
            if scope is None:
                scope = Scope.from_hosts([host], include_subdomains=include_sub, source="target")
            else:
                scope.add_hosts([host])
        except ValueError as exc:
            raise PipelineError(str(exc))
        # An explicit auto-scope target must never be widened to subdomains unless
        # the caller asked for it; extra/scope-file hosts keep their own flags.
    if host and scope is not None:
        # Ensure target host rule itself matches the CLI toggle for include_subdomains.
        scope.include_subdomains = include_sub
    if extra:
        if scope is None:
            raise PipelineError("Extra scope hosts require a target or --scope")
        try:
            scope.add_hosts(extra)
        except ValueError as exc:
            raise PipelineError(str(exc))
    if target_seed:
        seeds.append(target_seed)
    for u in merged.get("seeds", []):
        if isinstance(u, str) and is_http_url(u) and u not in seeds:
            seeds.append(u)
    return scope, seeds, [], errors


def _effective_network_seeds(seeds: List[str], url_files: List[str], har_urls: List[str]) -> Tuple[List[str], List[str], List[str]]:
    """Return (page_seeds, asset_seed_urls, errors)."""
    pages: List[str] = []
    assets: List[str] = []
    errors: List[str] = []
    for s in seeds:
        if s not in pages:
            pages.append(s)
    for path in url_files:
        try:
            urls = parse_url_list_file(path)
        except (OSError, ValueError) as exc:
            errors.append("%s: %s" % (path, exc))
            continue
        for u in urls:
            if u not in pages:
                pages.append(u)
    for u in har_urls:
        if u not in assets:
            assets.append(u)
    return pages, assets, errors


def _hint_for_url(url: str) -> str:
    p = urlsplit(url)
    path = p.path.lower()
    if path.endswith(".map"):
        return "map"
    if "manifest" in path.rsplit("/", 1)[-1] or path.endswith(".webmanifest"):
        return "manifest"
    if path.endswith((".json",)):
        return "json"
    return "js"


def _run_meta(req: ScanRequest, run_id: str, domain: str, scope: Optional[Scope],
              started_at: str, status: str = "running") -> Dict[str, Any]:
    return {
        "id": run_id,
        "domain": domain,
        "target": req.target,
        "started_at": started_at,
        "finished_at": "",
        "status": status,
        "preset": req.preset,
        "options": safe_options(req),
        "scope": scope.to_dict() if scope else {},
        "show_secrets": bool(req.show_secrets),
        "snapshot": bool(req.snapshot),
        "watch": bool(req.watch),
        "label": "",
        "diff_summary": "",
        "error": "",
    }


def safe_options(req: ScanRequest) -> Dict[str, Any]:
    return {
        "depth": req.options.get("depth"), "max_pages": req.options.get("max_pages"),
        "max_files": req.options.get("max_files"), "rate": req.options.get("rate"),
        "timeout": req.options.get("timeout"), "retries": req.options.get("retries"),
        "max_file_mb": req.options.get("max_file_mb"), "max_total_mb": req.options.get("max_total_mb"),
        "include_subdomains": bool(req.options.get("include_subdomains", req.include_subdomains)),
        "show_secrets": bool(req.show_secrets), "snapshot": bool(req.snapshot),
        "preset": req.preset,
    }


def run_scan(req: ScanRequest) -> Dict[str, Any]:
    """Run collect + analyze + reports. Returns a summary dict with report data."""
    started = time.monotonic()
    run_id = req.run_id or (time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    started_at = utc_now()
    warnings: List[str] = []
    errors: List[str] = []

    merged: Dict[str, Any] = {
        "seeds": [], "scope_hosts": [], "config": {}, "custom_rules": [], "rule_errors": [],
        "suppressions": [], "import_errors": [], "har_bundle_urls": [], "preloaded": [],
        "findings_import": None, "kinds": [], "scope_include_subdomains": None,
    }
    _load_json_objects(req, merged)
    config = dict(merged.get("config", {}))

    # Options: preset defaults <- request.options <- JSON scan config (explicit UI options win).
    preset = req.preset or config.get("preset") or "standard"
    opts = options_for_preset(preset)
    for k, v in dict(req.options or {}).items():
        if v is not None:
            opts[k] = v
    for k in ("depth", "max_files", "max_pages", "rate", "timeout", "retries",
              "max_file_mb", "max_total_mb", "include_subdomains", "show_secrets", "snapshot"):
        if k in config and config[k] is not None:
            if k not in (req.options or {}):
                opts[k] = config[k]
    if config.get("target") and not req.target and not req.scope_file:
        req.target = str(config["target"])
    if req.show_secrets:
        opts["show_secrets"] = True
    show_secrets = bool(req.show_secrets or opts.get("show_secrets"))
    snapshot_enabled = bool(req.snapshot and opts.get("snapshot", True))

    local_mode = bool(req.local_dir or req.local_files)
    scope, seeds, _, _ = _resolve_scope(req, merged)
    har = _load_har_files(list(req.har_files))
    warnings.extend(har.get("errors", []))
    har_urls = [u for u in har["bundle_urls"]] + [u for u in merged.get("har_bundle_urls", []) if isinstance(u, str)]
    preloaded_list = list(har["preloaded"]) + list(merged.get("preloaded", []))
    preloaded: Dict[str, Tuple[bytes, str]] = {}
    for item in preloaded_list:
        url = item.get("url")
        body = item.get("body")
        if isinstance(url, str) and isinstance(body, (bytes, bytearray)):
            try:
                norm = strip_url_fragment_keep_query(url.strip())
            except Exception:
                continue
            preloaded[norm] = (bytes(body), str(item.get("content_type") or ""))

    for cfg_key in ("seeds", "urls"):
        for u in config.get(cfg_key, []) if isinstance(config.get(cfg_key), list) else []:
            if isinstance(u, str) and is_http_url(u) and strip_url_fragment_keep_query(u) not in seeds:
                seeds.append(strip_url_fragment_keep_query(u))
    page_seeds, asset_seeds, seed_errors = _effective_network_seeds(
        seeds, list(req.url_files), har_urls)
    errors.extend(seed_errors)
    for e in merged.get("import_errors", []):
        warnings.append(e)
    for e in merged.get("rule_errors", []):
        warnings.append(e)

    if not local_mode:
        if not scope:
            raise PipelineError("Remote scans require a target URL/domain, --scope, or a scope JSON input")
        if not page_seeds and not asset_seeds:
            raise PipelineError("No seed URLs to collect (provide a target, --urls, JSON seeds, or a HAR)")
        # HAR preloaded assets outside scope are never requested or analyzed.
        asset_seeds = [(u, _hint_for_url(u)) for u in asset_seeds if is_http_url(u)]
        page_seeds = [u for u in page_seeds if is_http_url(u)]

    # Custom rules (JSON inputs) already validated; keep invalid messages visible.
    custom_rules = list(merged.get("custom_rules", []))
    rule_errors = list(merged.get("rule_errors", []))

    domain = (scope.primary() if scope else "") or req.options.get("domain") or "local"
    if not domain:
        domain = "local"
    out_dir = Path(req.out_dir).expanduser().resolve() if req.out_dir else Path.cwd() / ("js-secret-scanner-out-" + domain.replace("/", "_"))
    if req.state is not None and req.out_dir and not Path(req.out_dir).is_absolute():
        # UI hands absolute paths; keep relative paths relative to cwd for CLI.
        pass
    out_dir.mkdir(parents=True, exist_ok=True)

    meta = _run_meta(req, run_id, domain, scope, started_at)

    # Snapshot: if snapshot disabled, still use a temp dir for analysis and remove it at the end.
    temp_snapshot_dir: Optional[Path] = None
    if snapshot_enabled:
        snap = Snapshot(out_dir, run_meta=meta)
    else:
        temp_snapshot_dir = Path(tempfile.mkdtemp(prefix="bundlescope-snap-"))
        snap = Snapshot(temp_snapshot_dir, run_meta=meta)
    snap.scope = scope.to_dict() if scope else {"include_subdomains": False, "hosts": [], "effective_hosts": [], "primary": ""}
    snap.run_meta = meta

    cancel_event = req.cancel_event
    last_progress: Dict[str, Any] = {}
    def progress_cb(stats: Dict[str, Any]) -> None:
        last_progress.clear()
        last_progress.update(stats)
        if req.progress:
            try:
                req.progress(dict(stats))
            except Exception:
                pass

    auth_headers = dict(req.auth_headers)
    if req.header_file:
        try:
            loaded_headers = load_header_file(req.header_file)
            for k, v in loaded_headers.items():
                auth_headers.setdefault(k, v)
        except (OSError, ValueError) as exc:
            warnings.append("header file rejected: %s" % type(exc).__name__)
    auth_origins = sorted({_origin(u) for u in (page_seeds + [x[0] for x in asset_seeds]) if u})

    collect_status = "done"
    try:
        if local_mode:
            progress_cb({"phase": "collect", "status": "running", "pages": 0, "js_files": 0, "maps": 0,
                         "json_files": 0, "mb": 0, "queue": 0, "skipped_out_of_scope": 0, "elapsed": 0.0,
                         "current": ""})
            _ingest_local(req, snap)
            snap.stats = {
                "phase": "collect", "status": "done", "local": True,
                "pages": sum(1 for a in snap.assets if a.kind == "html"),
                "js_files": sum(1 for a in snap.assets if a.kind == "js"),
                "maps": sum(1 for a in snap.assets if a.kind == "map"),
                "json_files": sum(1 for a in snap.assets if a.kind in ("json", "manifest")),
                "manifests": sum(1 for a in snap.assets if a.kind == "manifest"),
                "mb": round(snap.total_blob_bytes() / (1024 * 1024), 3),
                "bytes": snap.total_blob_bytes(), "queue": 0, "skipped_out_of_scope": 0,
                "failed": 0, "skipped": 0, "elapsed": round(time.monotonic() - started, 2),
                "current": "", "files": len(snap.assets),
            }
            snap.save()
            progress_cb(dict(snap.stats))
        else:
            assert scope is not None
            copt = CollectOptions(
                depth=int(opts.get("depth", 2)), max_pages=int(opts.get("max_pages", 25)),
                max_files=int(opts.get("max_files", 300)), rate=float(opts.get("rate", 1.0)),
                timeout=float(opts.get("timeout", 20.0)), retries=int(opts.get("retries", 2)),
                max_file_bytes=int(float(opts.get("max_file_mb", 10)) * 1024 * 1024),
                max_total_bytes=int(float(opts.get("max_total_mb", 250)) * 1024 * 1024),
                user_agent="js-secret-scanner/1.0", auth_headers=auth_headers, auth_origins=auth_origins,
                cancel_event=cancel_event, progress_callback=progress_cb,
            )
            collector = Collector(
                snap, scope, copt, page_seeds,
                asset_seeds=list(asset_seeds),
                preloaded=preloaded,
            )
            stats = collector.run()
            collect_status = stats.get("status", "done")
            if collect_status == "canceled" or (cancel_event is not None and cancel_event.is_set()):
                collect_status = "canceled"
        if cancel_event is not None and cancel_event.is_set():
            collect_status = "canceled"

        progress_cb({"phase": "analyze", "status": collect_status if collect_status == "canceled" else "running",
                     **{k: v for k, v in snap.stats.items() if k not in ("phase", "status", "current")},
                     "current": "Analyzing snapshot"})
        manifest = json.loads(snap.manifest_path.read_text(encoding="utf-8")) if snap.manifest_path.is_file() else {
            "assets": [a.to_dict() for a in snap.assets], "out_of_scope": snap.out_of_scope,
            "scope": snap.scope, "stats": snap.stats, "run": snap.run_meta,
        }
        analysis = analyze_snapshot(snap.dir, manifest, custom_rules=custom_rules, rule_errors=rule_errors)

        # Merge collection stats + analysis stats.
        man_stats = dict(manifest.get("stats", {}))
        summary_stats = dict(man_stats)
        summary_stats.update(analysis.stats)
        summary_stats["collection_status"] = collect_status

        # Build report data.
        run_meta = dict(meta)
        run_meta["status"] = "canceled" if collect_status == "canceled" else "done"
        run_meta["finished_at"] = utc_now()
        run_meta["elapsed"] = round(time.monotonic() - started, 2)
        report_data = build_report_data(analysis, manifest, opts, run_meta, include_raw=False)
        report_data["summary"] = summary_stats
        report_data["import_errors"] = list(warnings)
        report_data["inputs"] = merged.get("kinds", [])

        # Apply previous-run diff.
        diff: Optional[Dict[str, Any]] = None
        if req.findings_import is not None or merged.get("findings_import") is not None:
            imported = req.findings_import if req.findings_import is not None else merged["findings_import"]
            try:
                # JSON inputs are parsed during _load_json_objects; accept either
                # the normalized {"fingerprints": [...], "endpoints": [...]} form
                # or a raw findings document here.
                if (isinstance(imported, dict) and isinstance(imported.get("fingerprints"), list)
                        and "findings" not in imported):
                    parsed_import = imported
                else:
                    parsed_import = parse_findings_import(imported)
                diff = diff_from_import(analysis, parsed_import)
            except ValueError as exc:
                warnings.append("previous findings import rejected: %s" % exc)
        if req.diff_from:
            try:
                prev_dir, prev_manifest, prev_analysis = analyze_previous(req.diff_from, custom_rules=custom_rules)
                prev_assets = [Asset.from_dict(a) for a in prev_manifest.get("assets", []) if isinstance(a, dict)]
                cur_assets = [Asset.from_dict(a) for a in manifest.get("assets", []) if isinstance(a, dict)]
                diff = compute_diff(cur_assets, analysis, prev_assets, prev_analysis,
                                    previous_label=str(req.diff_from))
            except Exception as exc:
                warnings.append("diff unavailable: %s" % type(exc).__name__)
        report_data["diff"] = diff
        report_data["import_errors"] = list(warnings)
        if diff:
            run_meta["diff_summary"] = diff.get("summary", "")
        report_data["run"] = run_meta

        # Suppressions: imported + persisted state per domain; notes from state.
        suppressions: List[Dict[str, Any]] = []
        if req.state is not None:
            imported_sup = [s for s in merged.get("suppressions", []) if isinstance(s, dict)]
            if imported_sup:
                req.state.import_suppressions(domain, imported_sup)
            suppressions.extend(req.state.load_suppressions(domain))
        else:
            suppressions.extend([s for s in merged.get("suppressions", []) if isinstance(s, dict)])
        apply_suppressions_to_dicts(report_data["findings"], suppressions)
        if req.state is not None:
            notes = req.state.load_notes(domain)
            for f in report_data["findings"]:
                if f.get("id") in notes:
                    f["note"] = notes[f["id"]]

        # Never persist raw values unless --show-secrets was explicitly requested.
        if show_secrets:
            by_key = {}
            for f in analysis.findings:
                by_key[(f.id)] = f.raw_value
            for f in report_data["findings"]:
                raw = by_key.get(f.get("id"))
                if raw is not None:
                    f["raw_value"] = raw
        report_data["settings"]["show_secrets"] = show_secrets

        write_reports(out_dir, report_data, show_secrets=show_secrets)
        # Snapshot manifest run metadata update.
        if snapshot_enabled:
            snap.run_meta = run_meta
            snap.stats = summary_stats
            snap.save()
        report_data["findings"] = redacted_copy(report_data)["findings"]
        report_data["output_dir"] = str(out_dir)
        report_data["import_warnings"] = warnings
        report_data["rule_errors"] = list(rule_errors)

        if req.state is not None:
            stored_meta = dict(run_meta)
            stored_meta.update({
                "out_dir": str(out_dir),
                "summary": {k: summary_stats.get(k) for k in (
                    "pages", "js_files", "maps", "json_files", "finding_count", "endpoint_count",
                    "classification_counts", "severity_counts", "skipped_out_of_scope", "mb")},
                "findings_count": len(report_data.get("findings", [])),
                "diff_summary": (diff or {}).get("summary", ""),
                "suppressed_count": sum(1 for f in report_data.get("findings", []) if f.get("suppressed")),
                "scope": report_data.get("scope", {}),
                "preset": req.preset,
                "show_secrets": show_secrets,
                "target": req.target,
                "label": req.options.get("label", "") if req.options else "",
                "watch": bool(req.watch),
                "options": safe_options(req) if req.options or True else {},
                "error": "",
            })
            req.state.save_run_meta(run_id, stored_meta)
            report_data["run"] = stored_meta
        progress_cb({"phase": "complete", "status": "canceled" if collect_status == "canceled" else "done",
                     "pages": summary_stats.get("pages", 0), "js_files": summary_stats.get("js_files", 0),
                     "maps": summary_stats.get("maps", 0), "json_files": summary_stats.get("json_files", 0),
                     "mb": summary_stats.get("mb", 0), "queue": 0,
                     "skipped_out_of_scope": summary_stats.get("skipped_out_of_scope", 0),
                     "elapsed": run_meta["elapsed"], "current": "",
                     "findings": len(report_data.get("findings", [])),
                     "endpoints": summary_stats.get("endpoint_count", 0)})
        return {
            "id": run_id, "status": run_meta["status"], "out_dir": str(out_dir),
            "report_data": report_data, "manifest": manifest, "analysis": analysis,
            "warnings": warnings,
        }
    except Exception as exc:
        # Record failed run metadata where a state store exists.
        if req.state is not None:
            failed_meta = dict(meta)
            failed_meta.update({"status": "failed", "finished_at": utc_now(),
                                "error": "%s: %s" % (type(exc).__name__, str(exc)[:300]),
                                "out_dir": str(out_dir)})
            try:
                req.state.save_run_meta(run_id, failed_meta)
            except Exception:
                pass
        raise
    finally:
        if temp_snapshot_dir is not None:
            shutil.rmtree(temp_snapshot_dir, ignore_errors=True)


def _origin(url: str) -> str:
    """Canonical origin matching HttpClient's auth-header origin gate."""
    from .core.urlutil import origin_of
    return origin_of(url)


def export_zip_for_dir(out_dir: str, include_snapshot: bool = False) -> bytes:
    from .reports import build_export_zip
    return build_export_zip(Path(out_dir), include_snapshot=include_snapshot)
