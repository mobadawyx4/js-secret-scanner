"""Bounded breadth-first collector: pages -> JS -> chunks/manifests/maps/JSON."""
from __future__ import annotations

import base64
import json
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ..core.urlutil import decode_text, normalize_url, path_extension, resolve_url
from ..models import Asset, safe_json_loads, sha256_hex, utc_now
from . import html as htmlmod
from . import jsrefs, manifests
from .http import FetchError, HttpClient, ScopeRefused, TooLarge, UnsupportedEncoding
from .scope import Scope
from .snapshot import Snapshot


@dataclass
class QueueItem:
    url: str
    hint: str = "auto"  # auto, page, js, map, json, manifest
    discovered_from: Optional[str] = None
    page_depth: int = 0
    asset_depth: int = 0
    existing: bool = False
    synthetic: bool = False


@dataclass
class CollectOptions:
    depth: int = 2
    max_pages: int = 50
    max_files: int = 500
    rate: float = 1.0
    timeout: float = 20.0
    retries: int = 2
    max_file_bytes: int = 10 * 1024 * 1024
    max_total_bytes: int = 250 * 1024 * 1024
    backoff_base: float = 0.5
    user_agent: str = "js-secret-scanner/0.1"
    auth_headers: Dict[str, str] = field(default_factory=dict)
    auth_origins: List[str] = field(default_factory=list)
    cancel_event: Any = None
    progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None
    sleeper: Any = None
    clock: Any = None


class Collector:
    def __init__(self, snapshot: Snapshot, scope: Scope, options: CollectOptions,
                 page_seeds: List[str], asset_seeds: Optional[List[Tuple[str, str]]] = None,
                 preloaded: Optional[Dict[str, Tuple[bytes, str]]] = None):
        self.snapshot = snapshot
        self.scope = scope
        self.opt = options
        self.preloaded: Dict[str, Tuple[bytes, str]] = dict(preloaded or {})
        self.http = HttpClient(
            scope=scope, rate=options.rate, timeout=options.timeout, retries=options.retries,
            max_file_bytes=options.max_file_bytes, auth_headers=options.auth_headers,
            auth_origins=options.auth_origins, backoff_base=options.backoff_base,
            sleeper=options.sleeper, clock=options.clock, user_agent=options.user_agent,
        )
        self.queue: deque = deque()
        self.visited: Set[str] = set()
        self.started = time.monotonic()
        self.pages_seen = 0
        self.files_seen = 0
        self.total_bytes = snapshot.total_blob_bytes()
        self.refused_count = len(snapshot.out_of_scope)
        self.canceled = False
        self._page_seeds = [normalize_url(u) for u in page_seeds]
        self._asset_seeds = [(normalize_url(u), hint) for u, hint in (asset_seeds or [])]
        self._init_existing()
        for u in self._page_seeds:
            self._enqueue(u, "auto", None, 0, 0)
        for u, hint in self._asset_seeds:
            self._enqueue(u, hint, "har", 0, 0)
        # A HAR may preload a bundle that was not listed in asset_seeds.
        for u in list(self.preloaded.keys()):
            nu = normalize_url(u)
            hint = "manifest" if "manifest" in nu.lower() else ("json" if path_extension(nu) in (".json", ".webmanifest") else "js")
            self._enqueue(nu, hint, "har", 0, 0)

    def _init_existing(self) -> None:
        for a in list(self.snapshot.assets):
            if a.status in ("fetched", "inline") and a.sha256 and self.snapshot.blob_exists(a.sha256):
                self.visited.add(a.url)
                if a.kind == "html":
                    self.pages_seen += 1
                elif not a.inline:
                    self.files_seen += 1
                self.queue.append(QueueItem(url=a.url, hint=a.kind, discovered_from=a.discovered_from,
                                            page_depth=a.page_depth, asset_depth=a.depth, existing=True,
                                            synthetic=a.inline))

    def _is_canceled(self) -> bool:
        ev = self.opt.cancel_event
        return bool(ev is not None and ev.is_set())

    def _enqueue(self, url: str, hint: str, discovered_from: Optional[str],
                 page_depth: int, asset_depth: int, synthetic: bool = False) -> None:
        if not url or synthetic:
            return
        if not url.lower().startswith(("http://", "https://")):
            return
        nu = normalize_url(url)
        if nu in self.visited:
            return
        if not self.scope.matches(nu):
            self.snapshot.add_out_of_scope(nu, discovered_from or "", hint)
            self.refused_count = len(self.snapshot.out_of_scope)
            return
        self.visited.add(nu)
        self.queue.append(QueueItem(url=nu, hint=hint, discovered_from=discovered_from,
                                    page_depth=page_depth, asset_depth=asset_depth))

    def _stats(self, phase: str = "collect", current: str = "", status: str = "running") -> Dict[str, Any]:
        pages = js = maps = jsons = manifests_n = failed = skipped = 0
        for a in self.snapshot.assets:
            if a.kind == "html" and a.status == "fetched":
                pages += 1
            elif a.status == "fetched" and a.kind == "js":
                js += 1
            elif a.status == "fetched" and a.kind == "map":
                maps += 1
            elif a.status == "fetched" and a.kind == "json":
                jsons += 1
            elif a.status == "fetched" and a.kind == "manifest":
                manifests_n += 1
            elif a.status == "failed":
                failed += 1
            elif a.status == "skipped":
                skipped += 1
        stored_total = self.snapshot.total_blob_bytes()
        return {
            "phase": phase,
            "status": status,
            "pages": pages,
            "js_files": js,
            "maps": maps,
            "json_files": jsons + manifests_n,
            "manifests": manifests_n,
            "mb": round(stored_total / (1024 * 1024), 3),
            "bytes": stored_total,
            "queue": len(self.queue),
            "skipped_out_of_scope": len(self.snapshot.out_of_scope),
            "failed": failed,
            "skipped": skipped,
            "elapsed": round(time.monotonic() - self.started, 2),
            "current": current,
        }

    def _emit(self, phase: str = "collect", current: str = "", status: str = "running") -> None:
        if self.opt.progress_callback:
            try:
                self.opt.progress_callback(self._stats(phase, current, status))
            except Exception:
                pass

    def run(self) -> Dict[str, Any]:
        self._emit()
        try:
            while self.queue:
                if self._is_canceled():
                    self.canceled = True
                    break
                item = self.queue.popleft()
                self._emit(current=item.url)
                self._process(item)
                # Persist progressively so a crash or cancel leaves a resumable snapshot.
                self.snapshot.stats = self._stats(status="canceled" if self.canceled else "running")
                self.snapshot.save()
        finally:
            status = "canceled" if self.canceled or self._is_canceled() else "done"
            self.canceled = status == "canceled"
            self.snapshot.stats = self._stats(phase="collect", status=status)
            self.snapshot.save()
            self._emit(phase="collect", status=status)
        return self.snapshot.stats

    def _record_failure(self, item: QueueItem, status: str, reason: str, http_status: Optional[int] = None) -> None:
        a = Asset(url=item.url, final_url=item.url, kind=item.hint if item.hint in ("js", "json", "manifest", "map", "html") else "other",
                  status=status, http_status=http_status, discovered_from=item.discovered_from,
                  depth=item.asset_depth, reason=reason[:300])
        self.snapshot.add_asset(a)

    def _process(self, item: QueueItem) -> None:
        if item.existing:
            a = self.snapshot.asset_by_url(item.url)
            if a is None or not a.sha256 or not self.snapshot.blob_exists(a.sha256):
                return
            body = self.snapshot.read_blob(a.sha256)
            self._handle_asset(item, a, body, ctype=a.content_type, is_new=False)
            return

        # Existing successful non-inline assets were already queued as existing.
        prior = self.snapshot.asset_by_url(item.url)
        if prior is not None and prior.status in ("fetched", "inline") and prior.sha256 and self.snapshot.blob_exists(prior.sha256):
            item.existing = True
            self._process(item)
            return

        if item.hint in ("page", "auto"):
            if self.pages_seen >= self.opt.max_pages:
                self._record_failure(item, "skipped", "max-pages cap reached")
                return
        if item.hint in ("js", "json", "manifest", "map"):
            if self.files_seen >= self.opt.max_files:
                self._record_failure(item, "skipped", "max-files cap reached")
                return

        # Use preloaded HAR bodies without a network request.
        pre = self.preloaded.get(item.url)
        if pre is not None:
            body, ctype = pre
            if len(body) > self.opt.max_file_bytes:
                self._record_failure(item, "skipped", "per-file cap exceeded")
                return
            final_url = item.url
            http_status = 200
            encoding = ""
        else:
            try:
                res = self.http.fetch(item.url)
            except ScopeRefused as exc:
                self.snapshot.add_out_of_scope(exc.url, item.discovered_from or item.url, "redirect")
                return
            except UnsupportedEncoding as exc:
                self._record_failure(item, "skipped", str(exc))
                return
            except TooLarge as exc:
                self._record_failure(item, "failed", str(exc))
                return
            except FetchError as exc:
                self._record_failure(item, "failed", str(exc), getattr(exc, "status", None))
                return
            body, final_url, ctype, http_status, encoding = res.body, res.final_url, res.content_type, res.status, res.encoding

        kind, skip_reason = self._classify_kind(item, final_url, ctype, body)
        if skip_reason:
            self._record_failure(item, "skipped", skip_reason, http_status)
            return
        if kind == "html":
            if item.hint not in ("page", "auto") or self.pages_seen >= self.opt.max_pages:
                self._record_failure(item, "skipped", "max-pages cap reached", http_status)
                return
        elif item.hint in ("auto", "page"):
            # An auto seed that is really a JS/JSON file still counts as a fetched file.
            if self.files_seen >= self.opt.max_files:
                self._record_failure(item, "skipped", "max-files cap reached", http_status)
                return

        digest = sha256_hex(body)
        if not self.snapshot.blob_exists(digest):
            if self.total_bytes + len(body) > self.opt.max_total_bytes:
                self._record_failure(item, "skipped", "max-total cap reached", http_status)
                return
            self.snapshot.write_blob(body)
            self.total_bytes += len(body)
        asset = Asset(
            url=item.url, final_url=final_url, kind=kind, sha256=digest, size=len(body),
            status="fetched", http_status=http_status, content_type=ctype[:200],
            discovered_from=item.discovered_from, depth=item.asset_depth,
            page_depth=item.page_depth, encoding=encoding,
        )
        self.snapshot.add_asset(asset)
        if kind == "html":
            self.pages_seen += 1
        else:
            self.files_seen += 1
        self._handle_asset(item, asset, body, ctype=ctype, is_new=True)

    def _classify_kind(self, item: QueueItem, url: str, ctype: str, body: bytes) -> Tuple[str, str]:
        ct = (ctype or "").split(";", 1)[0].strip().lower()
        ext = path_extension(url)
        head = body[:512].lstrip().lower()
        looks_html = b"<!doctype html" in head[:40] or b"<html" in head[:200] or head.startswith(b"<head") or head.startswith(b"<body")
        is_html = ct in ("text/html", "application/xhtml+xml") or looks_html
        is_js = ("javascript" in ct or "ecmascript" in ct or ct in ("text/x-javascript", "application/x-javascript")
                 or ext in (".js", ".mjs", ".cjs"))
        is_json = ("json" in ct or ext in (".json", ".webmanifest"))
        is_map = ext == ".map" or ct in ("application/json", "application/source-map") and ext == ".map"

        h = item.hint
        if h == "map":
            return ("map", "") if not is_html else ("other", "expected source map, got HTML")
        if h == "manifest":
            if is_html:
                return "other", "expected manifest JSON, got HTML"
            return "manifest", ""
        if h in ("json",):
            if is_html:
                return "other", "expected JSON, got HTML"
            return ("json", "")
        if h == "js":
            if is_html:
                return "other", "expected JavaScript, got HTML"
            if is_js or not ct or ct in ("text/plain", "application/octet-stream", "binary/octet-stream"):
                return "js", ""
            return "other", "unsupported content type for script: %s" % ct[:60]
        if h == "page":
            if is_html:
                return "html", ""
            # A link that redirected to a script or JSON asset.
            if is_js:
                return "js", ""
            if is_json:
                return ("manifest" if "manifest" in url.lower() or ext == ".webmanifest" else "json"), ""
            return "other", "expected HTML, got %s" % (ct or "unknown content type")
        # auto seed
        if is_html:
            return "html", ""
        if is_js:
            return "js", ""
        if is_map:
            return "map", ""
        if is_json:
            base = url.split("?", 1)[0].lower()
            if "manifest" in base.rsplit("/", 1)[-1] or base.endswith(".webmanifest"):
                return "manifest", ""
            return "json", ""
        if not ct or ct in ("text/plain", "application/octet-stream"):
            stripped = body[:64].lstrip()
            if stripped.startswith((b"{", b"[")):
                return "json", ""
            if ct == "text/plain":
                return "js", ""
        return "other", "unsupported seed content type: %s" % (ct or "unknown")

    def _handle_asset(self, item: QueueItem, asset: Asset, body: bytes,
                      ctype: str, is_new: bool = True) -> None:
        if asset.kind == "html":
            self._discover_html(asset, body, ctype)
        elif asset.kind == "js":
            text, _enc = decode_text(body, ctype)
            self._discover_js(asset, text)
        elif asset.kind == "manifest":
            text, _enc = decode_text(body, ctype)
            self._discover_manifest(asset, text)

    def _discover_html(self, asset: Asset, body: bytes, ctype: str) -> None:
        text, _enc = decode_text(body, ctype, is_html=True)
        parsed = htmlmod.parse_html(text)
        base = asset.final_url or asset.url
        if parsed.get("base_href"):
            base = resolve_url(base, parsed["base_href"]) or base
        classified = htmlmod.classify_links(parsed.get("links", []))
        for ref in classified["scripts"]:
            self._enqueue(resolve_url(base, ref), "js", asset.url, 0, 1)
        for ref in classified["manifests"]:
            self._enqueue(resolve_url(base, ref), "manifest", asset.url, 0, 1)
        for ref in classified["jsons"]:
            self._enqueue(resolve_url(base, ref), "json", asset.url, 0, 1)
        inline_js = 0
        inline_json = 0
        for sc in parsed.get("scripts", []):
            attrs = sc.get("attrs", {})
            src = (attrs.get("src") or "").strip()
            if src:
                self._enqueue(resolve_url(base, src), "js", asset.url, 0, 1)
                continue
            content = sc.get("content") or ""
            if not content.strip():
                continue
            stype = (attrs.get("type") or "").strip().lower()
            if stype == "importmap":
                try:
                    obj = safe_json_loads(content, max_bytes=2 * 1024 * 1024, max_depth=20)
                    imports = obj.get("imports", {}) if isinstance(obj, dict) else {}
                    for ref in imports.values():
                        if isinstance(ref, str):
                            target = resolve_url(base, ref)
                            if target and not target.startswith(("data:", "blob:")):
                                self._enqueue(target, "js", asset.url + "#importmap", 0, 1)
                except ValueError:
                    pass
                continue
            if stype in ("", "module", "text/javascript", "application/javascript",
                         "application/ecmascript", "text/ecmascript", "text/jscript", "text/babel"):
                inline_js += 1
                self._ingest_inline(asset, "js", inline_js, content)
            elif "json" in stype:
                inline_json += 1
                self._ingest_inline(asset, "json", inline_json, content)
        # Media/asset references are not collected, but out-of-scope ones are
        # still recorded as references (never requested).
        for ref in parsed.get("assets", []):
            target = resolve_url(base, ref)
            if not target or not target.lower().startswith(("http://", "https://")):
                continue
            if not self.scope.matches(target):
                self.snapshot.add_out_of_scope(target, asset.url, "asset")
        # Same-scope page links, bounded by page depth.
        for href in parsed.get("anchors", []):
            low = href.lower()
            if not href or href.startswith("#") or low.startswith(("mailto:", "javascript:", "tel:", "data:", "blob:")):
                continue
            target = resolve_url(base, href)
            if not target:
                continue
            if target.lower().startswith(("http://", "https://")):
                if not self.scope.matches(target):
                    self.snapshot.add_out_of_scope(target, asset.url, "link")
                    continue
                if asset.page_depth + 1 <= self.opt.depth:
                    self._enqueue(target, "page", asset.url, asset.page_depth + 1, 0)

    def _ingest_inline(self, parent: Asset, kind: str, index: int, text: str) -> None:
        synthetic = "%s#inline-%s-%d" % (parent.url, kind, index)
        if synthetic in self.visited:
            return
        self.visited.add(synthetic)
        body = text.encode("utf-8", "replace")
        if len(body) > self.opt.max_file_bytes:
            return
        digest = sha256_hex(body)
        if not self.snapshot.blob_exists(digest):
            if self.total_bytes + len(body) > self.opt.max_total_bytes:
                return
            self.snapshot.write_blob(body)
            self.total_bytes += len(body)
        a = Asset(url=synthetic, final_url=parent.final_url or parent.url, kind=kind, sha256=digest,
                  size=len(body), status="inline", http_status=None,
                  content_type="application/javascript" if kind == "js" else "application/json",
                  discovered_from=parent.url, depth=parent.depth, page_depth=parent.page_depth, inline=True)
        self.snapshot.add_asset(a)
        if kind == "js":
            self._discover_js(a, text)

    def _discover_js(self, asset: Asset, text: str) -> None:
        refs = jsrefs.extract_js_references(text, asset.final_url or asset.url)
        for u in refs["scripts"]:
            self._enqueue(u, "js", asset.url, 0, asset.depth + 1)
        for u in refs["manifests"]:
            self._enqueue(u, "manifest", asset.url, 0, asset.depth + 1)
        for u in refs["jsons"]:
            self._enqueue(u, "json", asset.url, 0, asset.depth + 1)
        for u in refs["maps"]:
            self._enqueue(u, "map", asset.url, 0, asset.depth + 1)
        for idx, (synthetic, raw) in enumerate(refs.get("inline_maps", []), 1):
            if synthetic in self.visited:
                continue
            self.visited.add(synthetic)
            if len(raw) > self.opt.max_file_bytes:
                continue
            digest = sha256_hex(raw)
            if not self.snapshot.blob_exists(digest):
                if self.total_bytes + len(raw) > self.opt.max_total_bytes:
                    continue
                self.snapshot.write_blob(raw)
                self.total_bytes += len(raw)
            a = Asset(url="%s#inline-sourcemap-%d" % (asset.url, idx),
                      final_url=asset.final_url or asset.url, kind="map", sha256=digest, size=len(raw),
                      status="inline", content_type="application/json", discovered_from=asset.url,
                      depth=asset.depth + 1, inline=True)
            self.snapshot.add_asset(a)

    def _discover_manifest(self, asset: Asset, text: str) -> None:
        try:
            obj = safe_json_loads(text, max_bytes=max(self.opt.max_file_bytes, 10 * 1024 * 1024), max_depth=80)
        except ValueError:
            return
        refs = manifests.extract_manifest_refs(obj, asset.final_url or asset.url)
        for u in refs["scripts"]:
            self._enqueue(u, "js", asset.url, 0, asset.depth + 1)
        for u in refs["maps"]:
            self._enqueue(u, "map", asset.url, 0, asset.depth + 1)
        for u in refs["jsons"]:
            self._enqueue(u, "json", asset.url, 0, asset.depth + 1)
        for u in refs["manifests"]:
            self._enqueue(u, "manifest", asset.url, 0, asset.depth + 1)
