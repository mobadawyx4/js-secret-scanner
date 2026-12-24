"""Analysis engine over a collected snapshot (JS, JSON, source maps)."""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ..collect.scope import Scope  # noqa: F401  (typing/import stability)
from ..core.urlutil import decode_text
from ..models import AnalysisResult, Asset, Candidate, Endpoint, Finding, safe_json_loads, sha256_hex
from ..redact import mask_value, redact_context
from . import candidates as candmod
from . import endpoints as epmod
from .classify import classify_candidate
from .rules import CustomRule
from .sourcemap import SourceMap, parse_source_map, source_display_path

_BUCKET_ORDER = {"likely_secret": 0, "review": 1, "intended_public": 2}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding_id(fp: str, dtype: str, source: str, line: int, col: int, key_path: str, origin: str) -> str:
    raw = "%s|%s|%s|%d|%d|%s|%s" % (fp, dtype, source, line, col, key_path, origin)
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def analyze_snapshot(snapshot_dir: Path, manifest: Dict[str, Any],
                     custom_rules: Optional[List[CustomRule]] = None,
                     rule_errors: Optional[List[str]] = None) -> AnalysisResult:
    snapshot_dir = Path(snapshot_dir)
    blobs = snapshot_dir / "blobs"
    assets = [Asset.from_dict(a) for a in manifest.get("assets", []) if isinstance(a, dict)]
    custom_rules = list(custom_rules or [])
    rule_errors = list(rule_errors or [])

    usable: List[Asset] = []
    for a in assets:
        if a.status not in ("fetched", "inline") or not a.sha256:
            continue
        if not (blobs / a.sha256).is_file():
            continue
        if a.kind not in ("js", "json", "manifest", "map"):
            continue
        usable.append(a)

    # ---- Parse source maps first ----
    maps_by_url: Dict[str, SourceMap] = {}
    maps_by_js: Dict[str, SourceMap] = {}
    source_map_sources: List[str] = []
    map_asset_ids: Set[int] = set()
    for a in usable:
        if a.kind != "map":
            continue
        try:
            text, _ = decode_text((blobs / a.sha256).read_bytes(), a.content_type)
            data = __import__("json").loads(text)
        except (OSError, ValueError, RecursionError):
            continue
        sm = SourceMap(data, a.url)
        if not sm.valid:
            continue
        map_asset_ids.add(id(a))
        maps_by_url[a.url] = sm
        if a.discovered_from:
            maps_by_js[a.discovered_from] = sm
        else:
            base = a.url.split("#", 1)[0]
            maps_by_js.setdefault(base[:-4] if base.endswith(".map") else base, sm)
        for s in sm.sources:
            disp = source_display_path(s)
            if disp and disp not in source_map_sources:
                source_map_sources.append(disp)

    # ---- Unique content hashes to analyze, preferring JS/JSON/manifest over map ----
    unique: Dict[str, Asset] = {}
    for a in usable:
        if a.kind == "map":
            continue
        if a.sha256 not in unique:
            unique[a.sha256] = a

    findings: List[Finding] = []
    endpoints: List[Endpoint] = []
    raw_by_source: Dict[str, List[str]] = defaultdict(list)
    hosts: Set[str] = set()
    analyzed_hashes: List[str] = []

    def register_raw(source: str, text_cands: List[Candidate], mapped_sources: Optional[List[str]] = None) -> None:
        vals = [c.value for c in text_cands if c.value and len(c.value) >= 3]
        if not vals:
            return
        for s in [source] + list(mapped_sources or []):
            if s:
                raw_by_source[s].extend(vals)

    def emit(c: Candidate, draft) -> None:
        fp = sha256_hex(c.value)
        source = c.original_source or c.source
        line = c.original_line or c.line
        col = c.original_column or c.column
        fid = _finding_id(fp, draft.type, source, line, col, c.key_path, c.origin)
        findings.append(Finding(
            id=fid, type=draft.type, classification=draft.classification,
            severity=draft.severity, confidence=float(draft.confidence),
            rationale=draft.rationale, masked_value=mask_value(c.value), fingerprint=fp,
            source=source, line=int(line), column=int(col), context=c.context,
            origin=c.origin, key_path=c.key_path, original_source=c.original_source,
            original_line=int(c.original_line), original_column=int(c.original_column),
            custom=bool(draft.custom), raw_value=c.value,
        ))

    def emit_classified(cands: List[Candidate], skip_ids: Optional[Set[int]] = None) -> None:
        """Classify candidates, preferring decoded/derived values over raw encodings."""
        skip_ids = skip_ids or set()
        derived_keys = {
            (c.source, c.line, c.column, c.context)
            for c in cands if c.derived
        }
        generic_raw = {"hardcoded_credential", "high_entropy_value", "jwt_signing_secret"}
        for c in cands:
            if id(c) in skip_ids:
                continue
            try:
                draft = classify_candidate(c.value, c.context, c.key_path, custom_rules, derived=c.derived)
            except Exception:
                draft = None
            if draft is None:
                continue
            if (not c.derived and draft.type in generic_raw and
                    (c.source, c.line, c.column, c.context) in derived_keys):
                continue
            emit(c, draft)

    def process_candidates(cands: List[Candidate], skip_when_mapped_content: bool = False,
                           sm: Optional[SourceMap] = None) -> None:
        mapped_sources: List[str] = []
        skip_ids: Set[int] = set()
        if sm is not None:
            for c in cands:
                mp = sm.lookup(c.line, c.column)
                if not mp:
                    continue
                disp = source_display_path(mp["source"])
                if disp and disp not in mapped_sources:
                    mapped_sources.append(disp)
                if mp.get("has_content"):
                    if skip_when_mapped_content:
                        skip_ids.add(id(c))
                else:
                    c.original_source = disp
                    c.original_line = mp["line"]
                    c.original_column = mp["column"]
                    c.generated_source = c.source
                    c.generated_line = c.line
                    c.generated_column = c.column
        register_raw(cands[0].source if cands else "", cands, mapped_sources)
        emit_classified(cands, skip_ids)

    def process_endpoints(eps: List[Endpoint], sm: Optional[SourceMap] = None,
                          skip_when_mapped_content: bool = False) -> None:
        for e in eps:
            if sm is not None:
                mp = sm.lookup(e.line, e.column)
                if mp:
                    disp = source_display_path(mp["source"])
                    if mp.get("has_content") and skip_when_mapped_content:
                        continue
                    e.source = disp or e.source
                    e.line = int(mp["line"])
                    e.column = int(mp["column"])
            endpoints.append(e)

    def process_json_text(text: str, source_name: str) -> None:
        try:
            obj = safe_json_loads(text, max_bytes=max(len(text.encode("utf-8", "replace")) + 1024, 1024),
                                  max_depth=100)
        except ValueError:
            return
        cands = candmod.extract_json_candidates(obj, source_name)
        eps = epmod.extract_json_endpoints(obj, source_name)
        hosts.update(epmod.referenced_hosts_from_texts([c.value for c in cands]))
        process_candidates(cands)
        endpoints.extend(eps)

    def process_js_text(text: str, source_name: str, sm: Optional[SourceMap] = None) -> None:
        cands = candmod.extract_js_candidates(text, source_name)
        eps = epmod.extract_js_endpoints(text, source_name)
        mapped_sources: List[str] = []
        skip_cands: Set[int] = set()
        skip_eps: Set[int] = set()
        if sm is not None:
            for c in cands:
                mp = sm.lookup(c.line, c.column)
                if not mp:
                    continue
                disp = source_display_path(mp["source"])
                if disp and disp not in mapped_sources:
                    mapped_sources.append(disp)
                if mp.get("has_content"):
                    skip_cands.add(id(c))
                else:
                    c.original_source = disp
                    c.original_line = mp["line"]
                    c.original_column = mp["column"]
            for e in eps:
                mp = sm.lookup(e.line, e.column)
                if not mp:
                    continue
                disp = source_display_path(mp["source"])
                if disp and disp not in mapped_sources:
                    mapped_sources.append(disp)
                if mp.get("has_content"):
                    skip_eps.add(id(e))
                else:
                    e.source = disp
                    e.line = int(mp["line"])
                    e.column = int(mp["column"])
        register_raw(source_name, cands, mapped_sources)
        hosts.update(epmod.referenced_hosts_from_texts([c.value for c in cands]))
        emit_classified(cands, skip_cands)
        for e in eps:
            if id(e) in skip_eps:
                continue
            endpoints.append(e)

        if sm is not None:
            for src_name, content in sm.embedded_sources():
                disp = source_display_path(src_name)
                if disp.lower().endswith(".json"):
                    process_json_text(content, disp)
                else:
                    # Embedded source positions are already original.
                    e_cands = candmod.extract_js_candidates(content, disp)
                    e_eps = epmod.extract_js_endpoints(content, disp)
                    register_raw(disp, e_cands)
                    hosts.update(epmod.referenced_hosts_from_texts([c.value for c in e_cands]))
                    emit_classified(e_cands)
                    endpoints.extend(e_eps)

    for digest, asset in unique.items():
        try:
            text, _ = decode_text((blobs / digest).read_bytes(), asset.content_type, is_html=asset.kind == "html")
        except OSError:
            continue
        analyzed_hashes.append(digest)
        if asset.kind in ("json", "manifest"):
            process_json_text(text, asset.url)
        elif asset.kind == "js":
            sm = maps_by_js.get(asset.url)
            process_js_text(text, asset.url, sm=sm)

    # ---- Redact finding contexts using every raw candidate in the same source ----
    for f in findings:
        f.context = redact_context(f.context, raw_by_source.get(f.source, []))

    # ---- Deduplicate findings and endpoints ----
    seen_f: Set[tuple] = set()
    uniq_findings: List[Finding] = []
    for f in findings:
        k = (f.fingerprint, f.type, f.source, f.line, f.column, f.key_path, f.origin)
        if k in seen_f:
            continue
        seen_f.add(k)
        uniq_findings.append(f)
    uniq_findings.sort(key=lambda f: (_BUCKET_ORDER.get(f.classification, 9),
                                      _SEV_ORDER.get(f.severity, 9), f.type, f.source, f.line, f.column, f.id))
    unique_eps = epmod._merge_endpoints(endpoints)

    # Include hosts explicitly referenced by endpoints even if candidates were skipped.
    extra_hosts = []
    for e in unique_eps:
        if "://" in e.endpoint:
            extra_hosts.append(e.endpoint)
    hosts.update(epmod.referenced_hosts_from_texts(extra_hosts))

    cls_counts = Counter(f.classification for f in uniq_findings)
    sev_counts = Counter(f.severity for f in uniq_findings)
    type_counts = Counter(f.type for f in uniq_findings)
    stats = {
        "finding_count": len(uniq_findings),
        "endpoint_count": len(unique_eps),
        "classification_counts": dict(sorted(cls_counts.items())),
        "severity_counts": dict(sorted(sev_counts.items())),
        "type_counts": dict(sorted(type_counts.items())),
        "referenced_host_count": len(hosts),
        "source_map_count": len(maps_by_url),
        "files_analyzed": len(analyzed_hashes),
    }
    return AnalysisResult(
        findings=uniq_findings, endpoints=unique_eps, referenced_hosts=sorted(hosts),
        source_map_sources=sorted(source_map_sources), rule_errors=rule_errors,
        stats=stats, analyzed_hashes=analyzed_hashes,
    )
