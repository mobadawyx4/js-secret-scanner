"""Local-only web UI server for js-secret-scanner (stdlib http.server, loopback only)."""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import threading
import time
import traceback
import urllib.parse
import uuid
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .analyze.rules import validate_custom_rules
from .collect.inputs import (detect_json_kind, load_json_text, parse_findings_import, parse_har_obj,
                             parse_scan_config_json, parse_seed_json, parse_suppressions_json)
from .collect.scope import Scope
from .models import safe_json_loads, utc_now
from .pipeline import (PRESETS, PipelineError, ScanRequest, _load_json_objects, _resolve_scope,
                       export_zip_for_dir, normalize_domain, run_scan, seed_url_from_target)
from .reports import endpoints_csv, redacted_copy
from .store import StateStore, apply_suppressions_to_dicts, read_json, suppression_matches, write_json_atomic
from .ui_assets import UI_HTML

MAX_UI_BODY = 8 * 1024 * 1024


def _now_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Job:
    def __init__(self, job_id: str, run_id: str, payload: Dict[str, Any], domain: str):
        self.id = job_id
        self.run_id = run_id
        self.payload = payload
        self.domain = domain
        self.status = "queued"  # queued, running, done, canceled, failed
        self.progress: Dict[str, Any] = {
            "phase": "queued", "status": "running", "pages": 0, "js_files": 0, "maps": 0,
            "json_files": 0, "mb": 0, "queue": 0, "skipped_out_of_scope": 0, "elapsed": 0,
            "current": "",
        }
        self.error = ""
        self.created_at = utc_now()
        self.finished_at = ""
        self.cancel_event = threading.Event()
        self.done_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.source = str(payload.get("source", "manual"))
        self.effective_scope: Dict[str, Any] = {}
        self.warnings: List[str] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "run_id": self.run_id, "status": self.status, "domain": self.domain,
            "progress": dict(self.progress), "error": self.error, "created_at": self.created_at,
            "finished_at": self.finished_at, "source": self.source,
            "effective_scope": self.effective_scope, "warnings": list(self.warnings[:20]),
            "target": self.payload.get("target", ""),
        }


class JobManager:
    def __init__(self, state: StateStore):
        self.state = state
        self.jobs: Dict[str, Job] = {}
        self.lock = threading.RLock()
        self.owner: Optional["BundleScopeServer"] = None

    def start_scan(self, payload: Dict[str, Any], source: str = "manual") -> Job:
        payload = dict(payload or {})
        payload["source"] = source
        req, domain, scope_dict = _request_from_payload(payload, self.state)
        job_id = uuid.uuid4().hex[:12]
        run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        job = Job(job_id, run_id, payload, domain)
        job.effective_scope = scope_dict
        job.source = source
        req.run_id = run_id
        req.out_dir = str(self.state.run_dir(run_id))
        req.state = self.state
        with self.lock:
            self.jobs[job_id] = job
            job.thread = threading.Thread(target=self._worker, args=(job, req), daemon=True,
                                          name="bundlescope-scan-" + job_id)
            job.thread.start()
        return job

    def _worker(self, job: Job, req: ScanRequest) -> None:
        job.status = "running"
        job.progress["phase"] = "collect"
        def cb(stats: Dict[str, Any]) -> None:
            job.progress.update(stats)
        req.progress = cb
        req.cancel_event = job.cancel_event
        try:
            result = run_scan(req)
            job.status = result.get("status", "done")
            if job.cancel_event.is_set():
                job.status = "canceled"
            job.warnings = list(result.get("report_data", {}).get("import_warnings", []))
            job.progress["phase"] = "complete"
            job.progress["status"] = job.status
        except Exception as exc:
            job.status = "failed"
            job.error = "%s: %s" % (type(exc).__name__, str(exc)[:500])
            job.progress["phase"] = "failed"
            job.progress["status"] = "failed"
        finally:
            job.finished_at = utc_now()
            try:
                job.progress["run_id"] = job.run_id
            except Exception:
                pass
            job.done_event.set()
            if self.owner is not None:
                try:
                    self.owner.on_job_finished(job)
                except Exception:
                    pass

    def get(self, job_id: str) -> Optional[Job]:
        with self.lock:
            return self.jobs.get(job_id)

    def list(self) -> List[Dict[str, Any]]:
        with self.lock:
            jobs = list(self.jobs.values())
        jobs.sort(key=lambda j: j.created_at, reverse=True)
        return [j.to_dict() for j in jobs[:50]]

    def cancel(self, job_id: str) -> Optional[Job]:
        job = self.get(job_id)
        if job is None:
            return None
        if job.status in ("queued", "running"):
            job.cancel_event.set()
        return job


def _preview_scope_dict(payload: Dict[str, Any]) -> Tuple[Optional[Scope], str, List[str], List[str]]:
    """Return (scope, domain, seeds, errors) for a UI payload without running."""
    json_objects = payload.get("json_inputs") or []
    if not isinstance(json_objects, list):
        json_objects = []
    extras = payload.get("extra_scope_hosts") or []
    if isinstance(extras, str):
        extras = [x.strip() for x in re.split(r"[,\s]+", extras) if x.strip()]
    if not isinstance(extras, list):
        extras = []
    req = ScanRequest(
        target=str(payload.get("target") or "").strip(),
        include_subdomains=bool(payload.get("include_subdomains", False)),
        extra_hosts=[str(x).strip() for x in extras if str(x).strip()],
        json_objects=json_objects,
    )
    merged = {"seeds": [], "scope_hosts": [], "config": {}, "custom_rules": [], "rule_errors": [],
              "suppressions": [], "import_errors": [], "har_bundle_urls": [], "preloaded": [],
              "findings_import": None, "kinds": [], "scope_include_subdomains": None}
    _load_json_objects(req, merged)
    errors: List[str] = list(merged.get("import_errors", []))
    try:
        scope, seeds, _, _ = _resolve_scope(req, merged)
    except (PipelineError, ValueError) as exc:
        return None, "", [], errors + [str(exc)[:300]]
    if req.options.get("label"):
        pass
    domain = (scope.primary() if scope else "") or "local"
    extra_seeds = payload.get("seeds") or []
    if isinstance(extra_seeds, str):
        extra_seeds = [x.strip() for x in extra_seeds.splitlines() if x.strip()]
    if isinstance(extra_seeds, list):
        for u in extra_seeds:
            if isinstance(u, str) and u.startswith(("http://", "https://")) and u not in seeds:
                seeds.append(u)
    return scope, domain, seeds, errors


def _request_from_payload(payload: Dict[str, Any], state: StateStore) -> Tuple[ScanRequest, str, Dict[str, Any]]:
    scope, domain, seeds, errors = _preview_scope_dict(payload)
    json_objects = payload.get("json_inputs") or []
    if not isinstance(json_objects, list):
        raise PipelineError("json_inputs must be an array")
    # Build option overrides only from keys actually supplied by the UI.
    option_keys = ("depth", "max_pages", "max_files", "rate", "timeout", "retries",
                   "max_file_mb", "max_total_mb", "include_subdomains", "snapshot")
    opts: Dict[str, Any] = {}
    for k in option_keys:
        if k in payload and payload[k] is not None:
            v = payload[k]
            if k in ("include_subdomains", "snapshot"):
                opts[k] = bool(v)
            else:
                if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                    raise PipelineError("%s must be a positive number" % k)
                opts[k] = v
    preset = str(payload.get("preset") or "standard")
    if preset not in PRESETS:
        raise PipelineError("Unknown preset: %s" % preset)
    if "rate" in opts and float(opts["rate"]) <= 0:
        raise PipelineError("rate must be greater than 0")
    if "rate" in opts and float(opts["rate"]) > 1000:
        raise PipelineError("rate must be at most 1000 req/s")
    if "max_files" in opts and opts["max_files"] < 1:
        raise PipelineError("max_files must be at least 1")
    if "max_pages" in opts and opts["max_pages"] < 1:
        raise PipelineError("max_pages must be at least 1")

    req = ScanRequest(
        target=str(payload.get("target") or "").strip(),
        include_subdomains=bool(payload.get("include_subdomains", False)),
        extra_hosts=[str(x).strip() for x in (payload.get("extra_scope_hosts") or []) if str(x).strip()],
        json_objects=json_objects,
        preset=preset, options=opts,
        show_secrets=bool(payload.get("show_secrets", False)),
        snapshot=bool(payload.get("snapshot", True)),
        diff_from=str(payload.get("diff_from") or ""),
        state=state, watch=bool(payload.get("watch", False)),
    )
    if isinstance(payload.get("seeds"), list):
        # Seed URLs supplied by the UI/JSON config.
        clean = [s.strip() for s in payload["seeds"] if isinstance(s, str) and s.strip().startswith(("http://", "https://"))]
        if clean:
            req.json_objects = list(req.json_objects) + [{"urls": clean}]
    if not req.target and scope is None:
        raise PipelineError("Enter a target domain or URL (or import a scope JSON)")
    if scope is None:
        raise PipelineError("Target must be a valid domain or URL")
    seeds_effective = list(seeds)
    if not seeds_effective and req.target:
        s = seed_url_from_target(req.target)
        if s:
            seeds_effective = [s]
    if not seeds_effective:
        raise PipelineError("No seed URL could be derived from the target")
    if not scope.matches(seeds_effective[0]) and not all(scope.matches(u) for u in seeds_effective):
        raise PipelineError("Seed URL is outside the effective scope")
    effective = scope.to_dict()
    return req, domain, effective


class WatchManager:
    def __init__(self, server: "BundleScopeServer"):
        self.server = server
        self.state = server.state
        self.jobs = server.jobs
        self.lock = threading.RLock()
        self.enabled = False
        self.interval_seconds = 300
        self.config: Dict[str, Any] = {}
        self.target = ""
        self.domain = ""
        self.previous_run_dir = ""
        self.last_run_id = ""
        self.last_diff_summary = ""
        self.last_check = ""
        self.next_run_at = ""
        self.events: List[Dict[str, Any]] = []
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        saved = read_json(self.state.dir / "watch.json", {})
        if isinstance(saved, dict):
            # Configuration is restored, but scheduling only runs while this
            # process is alive; we never install an OS service.
            self.interval_seconds = int(saved.get("interval_seconds") or 300)
            self.config = saved.get("config") if isinstance(saved.get("config"), dict) else {}
            self.target = str(saved.get("target") or "")
            self.domain = str(saved.get("domain") or "")
            self.events = [e for e in saved.get("events", []) if isinstance(e, dict)][-50:]
            self.last_diff_summary = str(saved.get("last_diff_summary") or "")
            self.last_run_id = str(saved.get("last_run_id") or "")

    def _save(self) -> None:
        try:
            write_json_atomic(self.state.dir / "watch.json", {
                "interval_seconds": self.interval_seconds, "config": self.config,
                "target": self.target, "domain": self.domain, "events": self.events[-50:],
                "last_diff_summary": self.last_diff_summary, "last_run_id": self.last_run_id,
                "last_check": self.last_check, "note": "active only while js-secret-scanner UI process is running",
            })
        except Exception:
            pass

    def status(self) -> Dict[str, Any]:
        with self.lock:
            active = bool(self.enabled and self.thread is not None and self.thread.is_alive())
            return {
                "enabled": active, "interval_seconds": self.interval_seconds,
                "target": self.target, "domain": self.domain,
                "last_run_id": self.last_run_id, "last_diff_summary": self.last_diff_summary,
                "last_check": self.last_check, "next_run_at": self.next_run_at if active else "",
                "events": list(self.events[-20:]), "saved_config": dict(self.config),
                "process_alive_only": True,
            }

    def start(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        interval = payload.get("interval_seconds")
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval < 1 or interval > 7 * 24 * 3600:
            raise PipelineError("interval_seconds must be between 1 and 604800")
        config = payload.get("config")
        if not isinstance(config, dict):
            raise PipelineError("Watch start requires a saved scan config object")
        config = dict(config)
        config["watch"] = True
        config.pop("diff_from", None)
        # Validate by building the ScanRequest (no network).
        req, domain, effective = _request_from_payload(config, self.state)
        target = str(config.get("target") or domain)
        # Seed previous run for diff: latest completed/canceled run for this domain.
        previous_dir = ""
        for meta in self.state.list_runs():
            if meta.get("domain") == domain and meta.get("status") in ("done", "canceled") and meta.get("out_dir"):
                previous_dir = str(meta.get("out_dir"))
                break
        self.stop()
        with self.lock:
            self.enabled = True
            self.interval_seconds = int(interval)
            self.config = config
            self.target = target
            self.domain = domain
            self.previous_run_dir = previous_dir
            self.next_run_at = _now_ts()
            self.stop_event = threading.Event()
            self.thread = threading.Thread(target=self._loop, daemon=True, name="bundlescope-watch")
            self.thread.start()
        self._save()
        return self.status()

    def stop(self) -> Dict[str, Any]:
        with self.lock:
            self.enabled = False
            self.stop_event.set()
            thread = self.thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        with self.lock:
            self.next_run_at = ""
        if self.config:
            self._save()
        return self.status()

    def _loop(self) -> None:
        while not self.stop_event.is_set():
            wait = max(0, int(self.interval_seconds))
            deadline = time.monotonic() + wait
            with self.lock:
                self.next_run_at = datetime.fromtimestamp(time.time() + wait, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            while time.monotonic() < deadline and not self.stop_event.is_set():
                self.stop_event.wait(min(0.25, max(0.01, deadline - time.monotonic())))
            if self.stop_event.is_set():
                break
            self._tick()
            # After a tick, wait another full interval before the next scan.
            deadline = time.monotonic() + max(1, int(self.interval_seconds))
            with self.lock:
                self.next_run_at = datetime.fromtimestamp(deadline, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            while time.monotonic() < deadline and not self.stop_event.is_set():
                self.stop_event.wait(min(0.25, max(0.01, deadline - time.monotonic())))

    def _tick(self) -> None:
        with self.lock:
            if self.stop_event.is_set() or not self.config:
                return
            config = dict(self.config)
            if self.previous_run_dir:
                config["diff_from"] = self.previous_run_dir
        try:
            job = self.jobs.start_scan(config, source="watch")
        except Exception as exc:
            event = {"at": utc_now(), "status": "failed", "error": str(exc)[:300], "run_id": "",
                     "diff_summary": ""}
            with self.lock:
                self.events.append(event)
                self.events = self.events[-50:]
                self.last_check = utc_now()
            self._save()
            return
        # Wait for completion or stop request.
        while not job.done_event.wait(0.2):
            if self.stop_event.is_set():
                job.cancel_event.set()
                job.done_event.wait(15.0)
                break
        diff_summary = ""
        try:
            meta = self.state.load_run_meta(job.run_id)
            if isinstance(meta, dict):
                diff_summary = str(meta.get("diff_summary") or "")
        except Exception:
            pass
        event = {
            "at": utc_now(), "status": job.status, "run_id": job.run_id,
            "diff_summary": diff_summary, "error": job.error,
            "findings": job.progress.get("findings"), "endpoints": job.progress.get("endpoints"),
        }
        with self.lock:
            self.events.append(event)
            self.events = self.events[-50:]
            self.last_check = utc_now()
            if job.status in ("done", "canceled"):
                self.last_run_id = job.run_id
                self.last_diff_summary = diff_summary
                self.previous_run_dir = str(self.state.run_dir(job.run_id))
        self._save()


class BundleScopeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    allow_reuse_port = False

    def __init__(self, addr: Tuple[str, int], state: StateStore, token: str, csrf_token: str):
        self.state = state
        self.token = token
        self.csrf_token = csrf_token
        self.jobs = JobManager(state)
        self.jobs.owner = self
        self.watch = WatchManager(self)
        self.write_lock = threading.RLock()
        self.server_started_at = utc_now()
        super().__init__(addr, Handler)

    def on_job_finished(self, job: Job) -> None:
        pass

    def server_close(self) -> None:
        try:
            self.watch.stop()
        except Exception:
            pass
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    server_version = "js-secret-scannerUI"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ---------- plumbing ----------
    def log_message(self, fmt: str, *args: Any) -> None:
        # Deliberately quiet: never log tokens from URLs.
        return

    def _allowed_hosts(self) -> List[str]:
        port = self.server.server_address[1]
        return ["127.0.0.1:%d" % port, "localhost:%d" % port]

    def _allowed_origins(self) -> List[str]:
        return ["http://" + h for h in self._allowed_hosts()]

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        return host in self._allowed_hosts()

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None and origin.strip().lower() not in self._allowed_origins():
            return False
        ref = self.headers.get("Referer")
        if ref:
            try:
                p = urllib.parse.urlsplit(ref)
                origin_from_ref = "%s://%s" % (p.scheme.lower(), p.netloc.lower())
            except ValueError:
                return False
            if origin_from_ref not in self._allowed_origins():
                return False
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs in ("cross-site", "same-site"):
            return False
        return True

    def _token_ok(self) -> bool:
        supplied = self.headers.get("X-BundleScope-Token") or ""
        if not supplied:
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            supplied = (q.get("token") or [""])[0]
        if not supplied:
            return False
        return hmac.compare_digest(str(supplied), str(self.server.token))

    def _csrf_ok(self) -> bool:
        supplied = self.headers.get("X-CSRF-Token") or ""
        return bool(supplied) and hmac.compare_digest(str(supplied), str(self.server.csrf_token))

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'; object-src 'none'")

    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self._security_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json_body(self) -> Any:
        length_raw = self.headers.get("Content-Length") or "0"
        try:
            length = int(length_raw)
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length < 0 or length > MAX_UI_BODY:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Request body must be UTF-8")
        try:
            return safe_json_loads(text, max_bytes=MAX_UI_BODY, max_depth=64)
        except ValueError as exc:
            raise ValueError(str(exc))

    def _preflight(self, state_changing: bool = False) -> bool:
        if not self._host_ok():
            self._send_error_json(403, "Invalid Host header (loopback only)")
            return False
        if state_changing and not self._origin_ok():
            self._send_error_json(403, "Cross-origin request rejected")
            return False
        if not self._token_ok():
            self._send_error_json(401, "Missing or invalid access token")
            return False
        if state_changing and not self._csrf_ok():
            self._send_error_json(403, "Missing or invalid CSRF token")
            return False
        return True

    def _run_view(self, run_id: str, include_meta: bool = True) -> Optional[Dict[str, Any]]:
        try:
            rdir = self.server.state.run_dir(run_id)
        except ValueError:
            return None
        meta = self.server.state.load_run_meta(run_id)
        if not isinstance(meta, dict):
            return None
        data = read_json(rdir / "ui_data.json")
        if not isinstance(data, dict):
            raw = read_json(rdir / "findings.json")
            data = redacted_copy(raw) if isinstance(raw, dict) else None
        if not isinstance(data, dict):
            data = {"findings": [], "endpoints": [], "assets": [], "summary": {}, "run": meta}
        data = redacted_copy(data)
        domain = str(meta.get("domain") or "")
        suppressions = self.server.state.load_suppressions(domain) if domain else []
        notes = self.server.state.load_notes(domain) if domain else {}
        findings = data.get("findings", [])
        if isinstance(findings, list):
            apply_suppressions_to_dicts([f for f in findings if isinstance(f, dict)], suppressions)
            for f in findings:
                if isinstance(f, dict):
                    f["note"] = notes.get(str(f.get("id", "")), f.get("note", "") or "")
                    f.pop("raw_value", None)
        data["run"] = {**{k: v for k, v in meta.items() if k != "findings"}, "out_dir": str(rdir)}
        data["reveal_available"] = bool(meta.get("show_secrets"))
        data["suppressions"] = suppressions
        data["import_warnings"] = list(data.get("import_warnings", []))
        data["rule_errors"] = list(data.get("rule_errors", []))
        return data

    def _find_finding(self, run_id: str, fid: str) -> Optional[Dict[str, Any]]:
        view = self._run_view(run_id)
        if not view:
            return None
        for f in view.get("findings", []):
            if isinstance(f, dict) and str(f.get("id")) == fid:
                return f
        return None

    # ---------- HTTP methods ----------
    def do_OPTIONS(self) -> None:
        # No CORS preflight support by design.
        self._send_error_json(405, "Method not allowed")

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._send_error_json(500, "Internal error")

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            try:
                self._send_error_json(500, "Internal error")
            except Exception:
                pass

    def do_DELETE(self) -> None:
        try:
            self._handle_delete()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            try:
                self._send_error_json(500, "Internal error")
            except Exception:
                pass

    def _handle_get(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            if not self._host_ok():
                self._send_error_json(403, "Invalid Host header (loopback only)")
                return
            if not self._token_ok():
                self._send_error_json(401, "Missing or invalid access token. Open the URL printed when starting --ui.")
                return
            self._send_bytes(200, UI_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path == "/favicon.ico":
            self._send_bytes(204, b"", "image/x-icon")
            return

        if not self._host_ok():
            self._send_error_json(403, "Invalid Host header (loopback only)")
            return
        if not self._token_ok():
            self._send_error_json(401, "Missing or invalid access token")
            return

        if path == "/api/state":
            runs = self._runs_summary()
            self._send_json(200, {
                "app": "js-secret-scanner", "version": "1.0.0", "csrf_token": self.server.csrf_token,
                "presets": PRESETS, "runs": runs, "jobs": self.server.jobs.list(),
                "watch": self.server.watch.status(), "started_at": self.server.server_started_at,
            })
            return

        if path == "/api/jobs":
            self._send_json(200, {"jobs": self.server.jobs.list()})
            return

        m = re.match(r"^/api/jobs/([a-z0-9]+)$", path)
        if m:
            job = self.server.jobs.get(m.group(1))
            if job is None:
                self._send_error_json(404, "Job not found")
                return
            # Include live run diff summary when the job references a finished run.
            out = job.to_dict()
            if job.status in ("done", "canceled"):
                meta = self.server.state.load_run_meta(job.run_id)
                if isinstance(meta, dict):
                    out["diff_summary"] = meta.get("diff_summary", "")
                    out["result_status"] = meta.get("status", job.status)
            self._send_json(200, out)
            return

        if path == "/api/runs":
            self._send_json(200, {"runs": self._runs_summary()})
            return

        if path == "/api/watch":
            self._send_json(200, self.server.watch.status())
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)$", path)
        if m:
            data = self._run_view(m.group(1))
            if data is None:
                self._send_error_json(404, "Run not found")
                return
            self._send_json(200, data)
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)/diff$", path)
        if m:
            data = self._run_view(m.group(1))
            if data is None:
                self._send_error_json(404, "Run not found")
                return
            self._send_json(200, {"diff": data.get("diff")})
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)/endpoints\.(csv|json)$", path)
        if m:
            run_id, fmt = m.group(1), m.group(2)
            data = self._run_view(run_id)
            if data is None:
                self._send_error_json(404, "Run not found")
                return
            if fmt == "csv":
                body = endpoints_csv(data).encode("utf-8")
                self._send_bytes(200, body, "text/csv; charset=utf-8",
                                 {"Content-Disposition": 'attachment; filename="endpoints-%s.csv"' % run_id})
            else:
                body = json.dumps(data.get("endpoints", []), indent=2, ensure_ascii=False).encode("utf-8")
                self._send_bytes(200, body, "application/json; charset=utf-8",
                                 {"Content-Disposition": 'attachment; filename="endpoints-%s.json"' % run_id})
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)/export\.zip$", path)
        if m:
            run_id = m.group(1)
            if self.server.state.load_run_meta(run_id) is None:
                self._send_error_json(404, "Run not found")
                return
            include_snapshot = (query.get("include_snapshot") or ["0"])[0] in ("1", "true", "yes")
            try:
                body = export_zip_for_dir(str(self.server.state.run_dir(run_id)), include_snapshot=include_snapshot)
            except FileNotFoundError:
                self._send_error_json(404, "Run files not found")
                return
            suffix = "-with-snapshot" if include_snapshot else ""
            self._send_bytes(200, body, "application/zip",
                             {"Content-Disposition": 'attachment; filename="js-secret-scanner-%s%s.zip"' % (run_id, suffix)})
            return

        if path == "/api/suppressions":
            domain = (query.get("domain") or [""])[0]
            if not domain:
                self._send_json(200, {"suppressions": []})
                return
            self._send_json(200, {"domain": domain, "suppressions": self.server.state.load_suppressions(domain)})
            return

        self._send_error_json(404, "Not found")

    def _handle_post(self) -> None:
        if not self._preflight(state_changing=True):
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_error_json(400, str(exc))
            return
        if not isinstance(body, dict):
            self._send_error_json(400, "JSON object body required")
            return

        if path == "/api/preview-scope":
            try:
                scope, domain, seeds, errors = _preview_scope_dict(body)
                out = {
                    "scope": scope.to_dict() if scope else None,
                    "domain": domain,
                    "seeds": seeds,
                    "import_errors": errors,
                    "errors": errors,
                }
                if scope is None and not errors:
                    out["errors"] = ["Enter a valid target domain or URL"]
                self._send_json(200, out)
            except Exception as exc:
                self._send_json(200, {"scope": None, "domain": "", "seeds": [], "errors": [str(exc)[:300]]})
            return

        if path == "/api/import-json":
            text = body.get("text")
            if not isinstance(text, str):
                if "json" in body:
                    try:
                        text = json.dumps(body["json"])
                    except (TypeError, ValueError):
                        self._send_error_json(400, "Invalid JSON value")
                        return
                else:
                    self._send_error_json(400, "Provide JSON text")
                    return
            try:
                obj = load_json_text(text)
            except ValueError as exc:
                self._send_json(200, {"valid": False, "kind": "unknown", "errors": [str(exc)], "summary": "Invalid JSON"})
                return
            kind = detect_json_kind(obj)
            errors: List[str] = []
            summary = ""
            try:
                if kind == "scope":
                    sc = Scope.from_json_obj(obj)
                    summary = "Scope hosts: " + ", ".join(sc.describe())
                elif kind == "seed_urls":
                    urls = parse_seed_json(obj)
                    summary = "%d seed URL(s)" % len(urls)
                elif kind == "har":
                    har = parse_har_obj(obj)
                    errors.extend(har.get("errors", []))
                    summary = "%d JS/JSON bundle URL(s), %d preloaded response bodies" % (
                        len(har.get("bundle_urls", [])), len(har.get("preloaded", [])))
                elif kind == "scan_config":
                    cfg, errs = parse_scan_config_json(obj)
                    errors.extend(errs)
                    summary = "Scan config keys: " + ", ".join(sorted(cfg.keys())) if cfg else "Scan config"
                elif kind == "custom_rules":
                    rules, errs = validate_custom_rules(obj)
                    errors.extend(errs)
                    summary = "%d valid custom rule(s)" % len(rules)
                elif kind == "suppressions":
                    sup, errs = parse_suppressions_json(obj)
                    errors.extend(errs)
                    summary = "%d suppression entr%s" % (len(sup), "y" if len(sup) == 1 else "ies")
                elif kind == "findings":
                    imp = parse_findings_import(obj)
                    summary = "Previous findings: %d fingerprint(s), %d endpoint(s)" % (
                        len(imp["fingerprints"]), len(imp["endpoints"]))
                else:
                    errors.append("Unrecognized JSON input type")
                    summary = "Unrecognized JSON input"
            except ValueError as exc:
                errors.append(str(exc))
            self._send_json(200, {"valid": not errors, "kind": kind, "errors": errors, "summary": summary})
            return

        if path == "/api/scan":
            try:
                job = self.server.jobs.start_scan(body, source="manual")
            except PipelineError as exc:
                self._send_error_json(422, str(exc))
                return
            except ValueError as exc:
                self._send_error_json(422, str(exc))
                return
            self._send_json(202, {"job_id": job.id, "run_id": job.run_id, "domain": job.domain,
                                  "effective_scope": job.effective_scope})
            return

        if path == "/api/watch":
            try:
                status = self.server.watch.start(body)
            except (PipelineError, ValueError) as exc:
                self._send_error_json(422, str(exc))
                return
            self._send_json(200, status)
            return

        m = re.match(r"^/api/jobs/([a-z0-9]+)/cancel$", path)
        if m:
            job = self.server.jobs.cancel(m.group(1))
            if job is None:
                self._send_error_json(404, "Job not found")
                return
            self._send_json(200, job.to_dict())
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)/reveal$", path)
        if m:
            run_id = m.group(1)
            meta = self.server.state.load_run_meta(run_id)
            if not isinstance(meta, dict):
                self._send_error_json(404, "Run not found")
                return
            if not meta.get("show_secrets"):
                self._send_error_json(403, "Reveal is only available for runs started with show_secrets enabled")
                return
            fid = str(body.get("finding_id") or "")
            rdir = self.server.state.run_dir(run_id)
            raw = read_json(rdir / "findings.json")
            if not isinstance(raw, dict):
                self._send_error_json(404, "Run data not found")
                return
            for f in raw.get("findings", []):
                if isinstance(f, dict) and str(f.get("id")) == fid:
                    if "raw_value" not in f:
                        self._send_error_json(404, "No raw value stored for this finding")
                        return
                    self._send_json(200, {"finding_id": fid, "raw_value": f.get("raw_value"),
                                          "warning": "Raw value revealed on explicit request. Not persisted by the UI."})
                    return
            self._send_error_json(404, "Finding not found")
            return

        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)/findings/([0-9a-fA-F]+)/(suppress|unsuppress|note)$", path)
        if m:
            run_id, fid, action = m.group(1), m.group(2), m.group(3)
            meta = self.server.state.load_run_meta(run_id)
            if not isinstance(meta, dict):
                self._send_error_json(404, "Run not found")
                return
            finding = self._find_finding(run_id, fid)
            if finding is None:
                self._send_error_json(404, "Finding not found")
                return
            domain = str(meta.get("domain") or "")
            if not domain:
                self._send_error_json(422, "Run has no domain for persistent suppressions")
                return
            with self.server.write_lock:
                if action == "note":
                    note = body.get("note", "")
                    if not isinstance(note, str):
                        self._send_error_json(400, "note must be a string")
                        return
                    self.server.state.set_note(domain, fid, note)
                elif action == "suppress":
                    mode = str(body.get("mode") or "fingerprint")
                    if mode not in ("fingerprint", "false_positive", "rule_path"):
                        self._send_error_json(400, "mode must be fingerprint or rule_path")
                        return
                    entry: Dict[str, Any] = {}
                    if mode == "rule_path" or body.get("rule_path"):
                        entry = {"rule": finding.get("type", ""), "path": finding.get("source", "")}
                    else:
                        entry = {"fingerprint": finding.get("fingerprint", "")}
                        if finding.get("type"):
                            entry["rule"] = finding.get("type")
                    if isinstance(body.get("note"), str) and body["note"].strip():
                        entry["note"] = body["note"].strip()[:500]
                    self.server.state.add_suppression(domain, entry)
                else:
                    self.server.state.remove_suppression(domain, finding)
            updated = self._find_finding(run_id, fid)
            self._send_json(200, {"finding": updated, "suppressions": self.server.state.load_suppressions(domain)})
            return

        self._send_error_json(404, "Not found")

    def _handle_delete(self) -> None:
        if not self._preflight(state_changing=True):
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        m = re.match(r"^/api/runs/([0-9A-Za-z_-]+)$", path)
        if m:
            run_id = m.group(1)
            try:
                meta = self.server.state.load_run_meta(run_id)
            except ValueError:
                meta = None
            if meta is None:
                self._send_error_json(404, "Run not found")
                return
            # Do not delete a directory while a job is still writing to it.
            with self.server.jobs.lock:
                for job in self.server.jobs.jobs.values():
                    if job.run_id == run_id and job.status in ("queued", "running"):
                        self._send_error_json(409, "Run is still in progress")
                        return
            with self.server.write_lock:
                ok = self.server.state.delete_run(run_id)
            self._send_json(200, {"deleted": bool(ok), "run_id": run_id})
            return

        if path == "/api/watch":
            self._send_json(200, self.server.watch.stop())
            return

        self._send_error_json(404, "Not found")

    def _runs_summary(self) -> List[Dict[str, Any]]:
        out = []
        for meta in self.server.state.list_runs():
            out.append({
                "id": meta.get("id", ""), "domain": meta.get("domain", ""),
                "target": meta.get("target", ""), "started_at": meta.get("started_at", ""),
                "finished_at": meta.get("finished_at", ""), "status": meta.get("status", ""),
                "preset": meta.get("preset", ""), "summary": meta.get("summary", {}),
                "findings_count": meta.get("findings_count", 0),
                "suppressed_count": meta.get("suppressed_count", 0),
                "diff_summary": meta.get("diff_summary", ""),
                "show_secrets": bool(meta.get("show_secrets")), "watch": bool(meta.get("watch")),
                "elapsed": meta.get("elapsed"),
                "label": meta.get("label", ""),
            })
        return out


def make_server(port: int = 8765, state: Optional[StateStore] = None,
                open_browser: bool = False, token: Optional[str] = None) -> BundleScopeServer:
    if not (0 <= int(port) <= 65535):
        raise OSError("Invalid port")
    state = state or StateStore()
    state.dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state.dir, 0o700)
    except OSError:
        pass
    access_token = token or secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    # Loopback only — never bind a wildcard or external interface.
    httpd = BundleScopeServer(("127.0.0.1", int(port)), state, access_token, csrf_token)
    httpd.ui_url = "http://127.0.0.1:%d/?token=%s" % (httpd.server_address[1], urllib.parse.quote(access_token))
    httpd.access_token = access_token
    httpd.csrf_token = csrf_token
    httpd.open_browser = open_browser
    return httpd


def serve_ui(port: int = 8765, state: Optional[StateStore] = None,
             open_browser: bool = True) -> None:
    httpd = make_server(port=port, state=state, open_browser=open_browser)
    url = httpd.ui_url
    print("js-secret-scanner UI listening on 127.0.0.1:%d (loopback only)" % httpd.server_address[1])
    print("Open this URL (includes a per-session access token):")
    print(url)
    print("Press Ctrl+C to stop. No external assets, CDNs, or notifications are used.")
    if open_browser:
        def _open() -> None:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        threading.Timer(0.4, _open).start()
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            httpd.watch.stop()
        except Exception:
            pass
        httpd.server_close()
        print("\njs-secret-scanner UI stopped.")
