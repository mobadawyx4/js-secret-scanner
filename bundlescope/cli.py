"""Command line entry point and watch loop."""
from __future__ import annotations

import argparse
import json
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

from .collect.inputs import load_json_file, parse_suppressions_json
from .pipeline import (PRESETS, PipelineError, ScanRequest, _load_json_objects, export_zip_for_dir,
                       options_for_preset, run_scan)
from .store import StateStore

VERSION = "1.0.0"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="js-secret-scanner.py",
        description="js-secret-scanner — scope-gated JS/JSON/source-map collection, secret triage, endpoint inventory, snapshots and a local UI (Python stdlib only).",
    )
    p.add_argument("target", nargs="?", default="", help="Target URL or domain (e.g. https://app.example.com)")
    p.add_argument("--version", action="version", version="js-secret-scanner " + VERSION)

    scope = p.add_argument_group("scope")
    scope.add_argument("--scope", default="", metavar="FILE", help="Scope file (one host per line; exact hosts by default)")
    scope.add_argument("--include-subdomains", action="store_true", help="Include subdomains of scoped hosts (default OFF)")
    scope.add_argument("--extra-host", action="append", default=[], metavar="HOST", help="Additional in-scope host (repeatable)")

    inp = p.add_argument_group("inputs")
    inp.add_argument("--urls", action="append", default=[], metavar="FILE", help="Extra seed URLs file (one URL per line)")
    inp.add_argument("--har", action="append", default=[], metavar="FILE", help="HAR file; JS/JSON bodies are analyzed locally without refetching")
    inp.add_argument("--json-file", action="append", default=[], metavar="FILE", help="JSON input (scope, seeds, HAR, scan config, custom rules, suppressions, previous findings); repeatable")
    inp.add_argument("--local-dir", default="", metavar="DIR", help="Analyze local JS/JSON/maps with no network access")
    inp.add_argument("--local-file", action="append", default=[], metavar="FILE", help="Local JS/JSON/map file to analyze with no network access (repeatable)")
    inp.add_argument("--header-file", default="", metavar="FILE", help="Auth headers for seed origins only (values are never logged or reported)")

    cfg = p.add_argument_group("collection")
    cfg.add_argument("--preset", choices=sorted(PRESETS), default="standard", help="Collection preset (default: standard)")
    cfg.add_argument("--depth", type=int, default=None, help="HTML page-link hop depth")
    cfg.add_argument("--max-pages", type=int, default=None)
    cfg.add_argument("--max-files", type=int, default=None)
    cfg.add_argument("--rate", type=float, default=None, help="Requests per second")
    cfg.add_argument("--timeout", type=float, default=None)
    cfg.add_argument("--retries", type=int, default=None)
    cfg.add_argument("--max-file-mb", type=float, default=None)
    cfg.add_argument("--max-total-mb", type=float, default=None)
    cfg.add_argument("--no-snapshot", action="store_true", help="Do not write raw snapshot blobs under <out>/snapshot")

    out = p.add_argument_group("output")
    out.add_argument("--out", default="", metavar="DIR", help="Output directory (default: ./js-secret-scanner-out-<domain>)")
    out.add_argument("--show-secrets", action="store_true", help="Explicitly include raw extracted values in findings.json/report.html (default: masked)")
    out.add_argument("--diff-from", default="", metavar="DIR", help="Compare against a previous output directory")
    out.add_argument("--suppressions", default="", metavar="FILE", help="Suppressions JSON to apply to this run")
    out.add_argument("--export-zip", nargs="?", const="__default__", default="", metavar="FILE", help="Write a ZIP export (redacted reports only by default)")
    out.add_argument("--zip-include-snapshot", action="store_true", help="With --export-zip, include raw snapshot blobs (sensitive evidence)")
    out.add_argument("--state-dir", default="", metavar="DIR", help="Persistent state directory for suppressions/notes/runs (default: ~/.bundlescope, kept for compatibility)")
    out.add_argument("--watch", type=int, default=0, metavar="SECONDS", help="Rescan locally in-process every N seconds and diff against the previous run")
    out.add_argument("--quiet", action="store_true", help="Only print errors and output paths")

    ui = p.add_argument_group("local UI")
    ui.add_argument("--ui", action="store_true", help="Start the local web UI bound to 127.0.0.1")
    ui.add_argument("--port", type=int, default=8765, help="UI port (default: 8765; loopback only)")
    ui.add_argument("--no-open", action="store_true", help="Do not auto-open the browser for the UI")
    return p


def _collect_options(args: argparse.Namespace) -> Dict[str, Any]:
    opts: Dict[str, Any] = {}
    mapping = {
        "depth": args.depth, "max_pages": args.max_pages, "max_files": args.max_files,
        "rate": args.rate, "timeout": args.timeout, "retries": args.retries,
        "max_file_mb": args.max_file_mb, "max_total_mb": args.max_total_mb,
    }
    for k, v in mapping.items():
        if v is not None:
            opts[k] = v
    if args.include_subdomains:
        opts["include_subdomains"] = True
    return opts


def _load_suppression_file(path: str) -> Any:
    obj = load_json_file(path)
    entries, errs = parse_suppressions_json(obj)
    if errs:
        raise PipelineError("Suppressions file rejected: " + "; ".join(errs[:5]))
    return {"suppressions": entries}


def _print_summary(result: Dict[str, Any], quiet: bool = False) -> None:
    data = result["report_data"]
    run = data.get("run", {})
    summary = data.get("summary", {})
    scope = data.get("scope", {})
    print("js-secret-scanner run %s — %s" % (run.get("id", result.get("id", "")), run.get("status", result.get("status", ""))))
    if quiet:
        print("Output: %s" % result["out_dir"])
        return
    print("Target: %s" % (run.get("domain") or scope.get("primary") or "local"))
    print("Effective scope: %s" % (", ".join(scope.get("effective_hosts", [])) or "(local only)"))
    print("Collected: pages=%s js=%s maps=%s json/manifests=%s stored=%.2f MB" % (
        summary.get("pages", 0), summary.get("js_files", 0), summary.get("maps", 0),
        summary.get("json_files", 0), float(summary.get("mb", 0) or 0)))
    cls = summary.get("classification_counts", {})
    print("Findings: total=%s likely_secret=%s review=%s intended_public=%s" % (
        summary.get("finding_count", 0), cls.get("likely_secret", 0), cls.get("review", 0),
        cls.get("intended_public", 0)))
    print("Endpoints: %s · referenced hosts: %s · out-of-scope blocked: %s · failed: %s · skipped: %s" % (
        summary.get("endpoint_count", 0), summary.get("referenced_host_count", 0),
        summary.get("skipped_out_of_scope", 0), summary.get("failed", 0), summary.get("skipped", 0)))
    if data.get("diff"):
        print("Diff: %s" % data["diff"].get("summary", ""))
    for w in data.get("import_warnings", [])[:10]:
        print("Warning: %s" % w)
    for e in data.get("rule_errors", [])[:10]:
        print("Rule error: %s" % e)
    for f in data.get("findings", []):
        if f.get("classification") == "likely_secret" and not f.get("suppressed"):
            print("  [secret] %s %s %s (%s:%s:%s)" % (
                f.get("type"), f.get("masked_value"), f.get("fingerprint", "")[:12],
                f.get("source"), f.get("line"), f.get("column")))
    print("Output: %s" % result["out_dir"])
    print("Reports: report.html · findings.json · endpoints.csv · summary.md")


def _make_request(args: argparse.Namespace, state: Optional[StateStore], out_dir: str,
                  diff_from: str = "", watch: bool = False) -> ScanRequest:
    opts = _collect_options(args)
    json_objects: List[Any] = []
    if args.suppressions:
        json_objects.append(_load_suppression_file(args.suppressions))
    req = ScanRequest(
        target=args.target, scope_file=args.scope,
        include_subdomains=bool(args.include_subdomains),
        extra_hosts=list(args.extra_host or []),
        url_files=list(args.urls or []), har_files=list(args.har or []),
        json_files=list(args.json_file or []), json_objects=json_objects,
        local_dir=args.local_dir, local_files=list(args.local_file or []),
        out_dir=out_dir, preset=args.preset, options=opts,
        header_file=args.header_file, diff_from=diff_from,
        show_secrets=bool(args.show_secrets), snapshot=not args.no_snapshot,
        state=state or StateStore(), watch=watch,
    )
    return req


def _safety_check(args: argparse.Namespace) -> None:
    if args.zip_include_snapshot and args.export_zip in ("", None):
        raise PipelineError("--zip-include-snapshot requires --export-zip")
    if args.include_subdomains and not args.target and not args.scope:
        raise PipelineError("--include-subdomains needs a target or --scope")
    if args.preset not in PRESETS:
        raise PipelineError("Unknown preset: %s" % args.preset)


def _run_watch(args: argparse.Namespace, state: StateStore) -> int:
    interval = max(1, int(args.watch))
    base_target = args.target or "local"
    from .pipeline import normalize_domain
    domain = normalize_domain(args.target) or "local"
    base = Path(args.out).expanduser().resolve() if args.out else (Path.cwd() / ("js-secret-scanner-watch-" + domain))
    base.mkdir(parents=True, exist_ok=True)
    previous_dir = ""
    cycle = 0
    try:
        while True:
            cycle += 1
            sub = base / ("run-%s-%03d" % (time.strftime("%Y%m%d-%H%M%S"), cycle))
            req = _make_request(args, state, str(sub), diff_from=previous_dir, watch=True)
            try:
                result = run_scan(req)
                _print_summary(result, quiet=args.quiet)
                diff = (result["report_data"].get("diff") or {})
                if previous_dir and diff.get("summary"):
                    print("[watch] change: %s" % diff["summary"])
                previous_dir = result["out_dir"]
            except PipelineError as exc:
                print("Watch run failed: %s" % exc, file=sys.stderr)
            print("[watch] next scan in %ds (Ctrl+C to stop)" % interval, flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nWatch stopped.")
        return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        _safety_check(args)
    except PipelineError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    state = StateStore(Path(args.state_dir).expanduser().resolve()) if args.state_dir else StateStore()

    if args.ui:
        from .ui_server import serve_ui
        try:
            serve_ui(port=args.port, state=state, open_browser=not args.no_open)
        except OSError as exc:
            print("Error: cannot start UI on 127.0.0.1:%d: %s" % (args.port, exc), file=sys.stderr)
            return 2
        return 0

    if args.watch:
        return _run_watch(args, state)

    if not (args.target or args.scope or args.local_dir or args.local_file or args.json_file or args.har or args.urls):
        parser.print_help()
        print("\nError: provide a target URL/domain, --local-dir/--local-file, or --json-file inputs (or use --ui).", file=sys.stderr)
        return 2

    try:
        out_dir = str(Path(args.out).expanduser().resolve()) if args.out else ""
        req = _make_request(args, state, out_dir, diff_from=args.diff_from)
        result = run_scan(req)
    except PipelineError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nCanceled.", file=sys.stderr)
        return 130
    except Exception as exc:
        print("Error: scan failed (%s: %s)" % (type(exc).__name__, str(exc)[:300]), file=sys.stderr)
        return 1

    _print_summary(result, quiet=args.quiet)
    if args.export_zip:
        try:
            data = export_zip_for_dir(result["out_dir"], include_snapshot=bool(args.zip_include_snapshot))
            if args.export_zip == "__default__":
                zpath = Path(result["out_dir"]) / "js-secret-scanner-export.zip"
            else:
                zpath = Path(args.export_zip).expanduser().resolve()
            zpath.write_bytes(data)
            print("ZIP export: %s%s" % (zpath, " (includes raw snapshot — sensitive evidence)" if args.zip_include_snapshot else " (redacted reports only)"))
        except Exception as exc:
            print("Error: ZIP export failed: %s" % exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
