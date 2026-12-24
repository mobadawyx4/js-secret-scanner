"""Shared data models for BundleScope (stdlib only)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: Any) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


@dataclass
class Asset:
    url: str
    final_url: str = ""
    kind: str = "other"  # html, js, map, json, manifest, other
    sha256: str = ""
    size: int = 0
    status: str = "pending"  # fetched, skipped, failed, refused, inline
    http_status: Optional[int] = None
    content_type: str = ""
    discovered_from: Optional[str] = None
    depth: int = 0
    page_depth: int = 0
    encoding: str = ""
    reason: str = ""
    inline: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Asset":
        names = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in names})


@dataclass
class Candidate:
    value: str
    source: str
    line: int
    column: int
    context: str = ""
    origin: str = "literal"  # literal, concat, base64, hex, charcode, template, json
    key_path: str = ""
    generated_source: str = ""
    generated_line: int = 0
    generated_column: int = 0
    original_source: str = ""
    original_line: int = 0
    original_column: int = 0
    derived: bool = False


@dataclass
class Finding:
    id: str
    type: str
    classification: str  # likely_secret, review, intended_public
    severity: str  # critical, high, medium, low, info
    confidence: float
    rationale: str
    masked_value: str
    fingerprint: str
    source: str
    line: int
    column: int
    context: str
    origin: str = "literal"
    key_path: str = ""
    original_source: str = ""
    original_line: int = 0
    original_column: int = 0
    custom: bool = False
    suppressed: bool = False
    note: str = ""
    raw_value: Optional[str] = field(default=None, repr=False)

    def to_dict(self, show_secrets: bool = False) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "id": self.id,
            "type": self.type,
            "classification": self.classification,
            "severity": self.severity,
            "confidence": round(float(self.confidence), 3),
            "rationale": self.rationale,
            "masked_value": self.masked_value,
            "fingerprint": self.fingerprint,
            "source": self.source,
            "line": self.line,
            "column": self.column,
            "context": self.context,
            "origin": self.origin,
            "key_path": self.key_path,
            "original_source": self.original_source,
            "original_line": self.original_line,
            "original_column": self.original_column,
            "custom": self.custom,
            "suppressed": self.suppressed,
            "note": self.note,
        }
        if show_secrets and self.raw_value is not None:
            d["raw_value"] = self.raw_value
        return d


@dataclass
class Endpoint:
    endpoint: str
    method: str = ""
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    auth_hints: List[str] = field(default_factory=list)
    graphql_operation: str = ""
    graphql_type: str = ""
    graphql_variables: List[str] = field(default_factory=list)
    websocket: bool = False
    source: str = ""
    line: int = 0
    column: int = 0
    confidence: float = 0.6

    def key(self) -> tuple:
        return (self.method.upper(), self.endpoint, self.graphql_operation)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    findings: List[Finding] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    referenced_hosts: List[str] = field(default_factory=list)
    source_map_sources: List[str] = field(default_factory=list)
    rule_errors: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    analyzed_hashes: List[str] = field(default_factory=list)

    def to_dict(self, show_secrets: bool = False) -> Dict[str, Any]:
        return {
            "findings": [f.to_dict(show_secrets) for f in self.findings],
            "endpoints": [e.to_dict() for e in self.endpoints],
            "referenced_hosts": list(self.referenced_hosts),
            "source_map_sources": list(self.source_map_sources),
            "rule_errors": list(self.rule_errors),
            "stats": dict(self.stats),
            "analyzed_hashes": list(self.analyzed_hashes),
        }


def safe_json_loads(text: str, max_bytes: int = 5 * 1024 * 1024, max_depth: int = 64) -> Any:
    """Parse JSON with explicit byte and nesting-depth limits."""
    if not isinstance(text, str):
        raise ValueError("JSON input must be text")
    raw = text.encode("utf-8", "replace")
    if len(raw) > max_bytes:
        raise ValueError("JSON input exceeds size limit of %d bytes" % max_bytes)
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting exceeds maximum depth of %d" % max_depth)
        elif ch in "]}":
            depth -= 1
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON: %s" % exc) from exc
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep") from exc
