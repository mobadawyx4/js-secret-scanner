"""JSON/file input auto-detection and validation (scope, seeds, HAR, config, rules...)."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from ..models import safe_json_loads
from .scope import Scope

MAX_JSON_IMPORT_BYTES = 5 * 1024 * 1024
MAX_JSON_DEPTH = 64
_ALLOWED_CONFIG_KEYS = {
    "target", "seeds", "urls", "preset", "include_subdomains", "extra_hosts",
    "extra_scope_hosts", "depth", "max_files", "max_pages", "rate", "timeout",
    "retries", "max_file_mb", "max_total_mb", "show_secrets", "snapshot",
    "scope_hosts", "refresh", "options",
}
_SCRIPT_EXT = (".js", ".mjs", ".cjs")
_JSON_EXT = (".json", ".webmanifest")


def strip_url_fragment_keep_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def is_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        p = urlsplit(value.strip())
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.hostname)


def detect_json_kind(obj: Any) -> str:
    if isinstance(obj, list):
        if obj and all(isinstance(x, str) for x in obj):
            return "seed_urls"
        if all(isinstance(x, dict) for x in obj) and obj and all(
            ("fingerprint" in x or ("rule" in x and "path" in x)) for x in obj
        ):
            return "suppressions"
        if not obj:
            return "seed_urls"
        return "unknown"
    if not isinstance(obj, dict):
        return "unknown"
    if isinstance(obj.get("log"), dict):
        return "har"
    if isinstance(obj.get("rules"), list):
        return "custom_rules"
    if isinstance(obj.get("suppressions"), list):
        return "suppressions"
    if isinstance(obj.get("findings"), list) and (
        "schema_version" in obj or "run" in obj or "endpoints" in obj or "scope" in obj
    ):
        return "findings"
    if isinstance(obj.get("hosts"), list) and not any(
        k in obj for k in ("preset", "target", "depth", "options")
    ):
        return "scope"
    if isinstance(obj.get("urls"), list) and set(obj.keys()) <= {"urls", "include_subdomains"}:
        return "seed_urls"
    if any(k in obj for k in ("preset", "target", "seeds", "options", "depth", "max_files", "max_pages", "rate")):
        return "scan_config"
    if isinstance(obj.get("urls"), list):
        return "seed_urls"
    return "unknown"


def parse_scope_json(obj: Any) -> Scope:
    return Scope.from_json_obj(obj)


def parse_seed_json(obj: Any) -> List[str]:
    if isinstance(obj, list):
        urls = obj
    elif isinstance(obj, dict) and isinstance(obj.get("urls"), list):
        urls = obj["urls"]
    else:
        raise ValueError("Seed URL JSON must be a string array or {\"urls\": [...]}")
    out: List[str] = []
    for u in urls:
        if not is_http_url(u):
            raise ValueError("Invalid seed URL: %r" % (u,))
        out.append(strip_url_fragment_keep_query(u.strip()))
    return out


def _num(cfg: Dict[str, Any], key: str, lo: float, hi: float, integer: bool = False, errors: List[str] = None) -> None:
    if key not in cfg or cfg[key] is None:
        return
    v = cfg[key]
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        errors.append("%s must be a number" % key)
        cfg.pop(key, None)
        return
    if integer and int(v) != v:
        errors.append("%s must be an integer" % key)
        cfg.pop(key, None)
        return
    if not (lo <= v <= hi):
        errors.append("%s must be between %s and %s" % (key, lo, hi))
        cfg.pop(key, None)
        return
    cfg[key] = int(v) if integer else float(v)


def parse_scan_config_json(obj: Any) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    if not isinstance(obj, dict):
        return {}, ["Scan config JSON must be an object"]
    cfg = dict(obj)
    if isinstance(cfg.get("options"), dict):
        opts = cfg.pop("options")
        for k, v in opts.items():
            cfg.setdefault(k, v)
    if "extra_scope_hosts" in cfg and "extra_hosts" not in cfg:
        cfg["extra_hosts"] = cfg.pop("extra_scope_hosts")
    for k in list(cfg.keys()):
        if k not in _ALLOWED_CONFIG_KEYS:
            errors.append("Unknown scan config key: %s" % k)
            cfg.pop(k, None)
    if "preset" in cfg and cfg["preset"] not in ("quick", "standard", "deep"):
        errors.append("preset must be quick, standard, or deep")
        cfg.pop("preset", None)
    for key in ("include_subdomains", "show_secrets", "snapshot"):
        if key in cfg and not isinstance(cfg[key], bool):
            errors.append("%s must be true or false" % key)
            cfg.pop(key, None)
    _num(cfg, "depth", 0, 10, True, errors)
    _num(cfg, "max_files", 1, 20000, True, errors)
    _num(cfg, "max_pages", 1, 5000, True, errors)
    _num(cfg, "rate", 0.05, 1000, False, errors)
    _num(cfg, "timeout", 1, 300, False, errors)
    _num(cfg, "retries", 0, 10, True, errors)
    _num(cfg, "max_file_mb", 0.01, 500, False, errors)
    _num(cfg, "max_total_mb", 0.1, 20000, False, errors)
    for key in ("target",):
        if key in cfg and cfg[key] is not None and not isinstance(cfg[key], str):
            errors.append("target must be a string")
            cfg.pop(key, None)
    for key in ("seeds", "urls", "extra_hosts", "scope_hosts"):
        if key not in cfg:
            continue
        val = cfg[key]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            errors.append("%s must be an array of strings" % key)
            cfg.pop(key, None)
    if isinstance(cfg.get("seeds"), list):
        for u in cfg["seeds"]:
            if not is_http_url(u):
                errors.append("Invalid seed URL in config: %r" % (u,))
    return cfg, errors


def parse_suppressions_json(obj: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    errors: List[str] = []
    if isinstance(obj, dict) and isinstance(obj.get("suppressions"), list):
        entries = obj["suppressions"]
    elif isinstance(obj, list):
        entries = obj
    else:
        return [], ["Suppressions JSON must be an array or {\"suppressions\": [...]}"]
    out: List[Dict[str, Any]] = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            errors.append("Suppression %d must be an object" % i)
            continue
        fp = e.get("fingerprint")
        rule = e.get("rule")
        path = e.get("path")
        if fp is not None and (not isinstance(fp, str) or not re.match(r"^[0-9a-fA-F]{16,128}$", fp)):
            errors.append("Suppression %d has an invalid fingerprint" % i)
            continue
        if fp is None and (not isinstance(rule, str) or not rule or not isinstance(path, str) or not path):
            errors.append("Suppression %d needs a fingerprint or both rule and path" % i)
            continue
        item: Dict[str, Any] = {}
        if fp is not None:
            item["fingerprint"] = fp.lower()
        if isinstance(rule, str) and rule:
            item["rule"] = rule[:200]
        if isinstance(path, str) and path:
            item["path"] = path[:1000]
        if isinstance(e.get("note"), str):
            item["note"] = e["note"][:500]
        out.append(item)
    return out, errors


def parse_har_obj(obj: Any) -> Dict[str, Any]:
    errors: List[str] = []
    if not isinstance(obj, dict) or not isinstance(obj.get("log"), dict) or not isinstance(obj["log"].get("entries"), list):
        return {"bundle_urls": [], "preloaded": [], "errors": ["Invalid HAR: missing log.entries array"]}
    bundle_urls: List[str] = []
    preloaded: List[Dict[str, Any]] = []
    seen = set()
    entries = obj["log"]["entries"]
    if len(entries) > 20000:
        errors.append("HAR has too many entries; only first 20000 considered")
        entries = entries[:20000]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        url = req.get("url")
        if not is_http_url(url):
            continue
        url = strip_url_fragment_keep_query(url.strip())
        if url in seen:
            continue
        seen.add(url)
        content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        mime = str(content.get("mimeType") or resp.get("content", {}).get("mimeType") or "")
        path = urlsplit(url).path.lower()
        is_script = "javascript" in mime.lower() or "ecmascript" in mime.lower() or path.endswith(_SCRIPT_EXT)
        is_json = "json" in mime.lower() or path.endswith(_JSON_EXT)
        if not (is_script or is_json):
            continue
        bundle_urls.append(url)
        text = content.get("text")
        if isinstance(text, str):
            body: Optional[bytes] = None
            if content.get("encoding") == "base64":
                try:
                    body = base64.b64decode(text, validate=False)
                except Exception:
                    body = None
            else:
                body = text.encode("utf-8", "replace")
            if body is not None and len(body) <= 25 * 1024 * 1024:
                preloaded.append({
                    "url": url,
                    "body": body,
                    "content_type": mime or ("application/json" if is_json else "application/javascript"),
                })
    return {"bundle_urls": bundle_urls, "preloaded": preloaded, "errors": errors}


def parse_findings_import(obj: Any) -> Dict[str, Any]:
    if not isinstance(obj, dict) or not isinstance(obj.get("findings"), list):
        raise ValueError("Previous findings JSON must contain a 'findings' array")
    fps = []
    for f in obj["findings"]:
        if isinstance(f, dict) and isinstance(f.get("fingerprint"), str):
            fps.append(f["fingerprint"].lower())
    endpoints = []
    for e in obj.get("endpoints", []):
        if isinstance(e, dict) and isinstance(e.get("endpoint"), str):
            endpoints.append({"method": str(e.get("method", "")), "endpoint": e["endpoint"],
                              "graphql_operation": str(e.get("graphql_operation", ""))})
    return {"fingerprints": fps, "endpoints": endpoints}


def load_json_text(text: str) -> Any:
    return safe_json_loads(text, max_bytes=MAX_JSON_IMPORT_BYTES, max_depth=MAX_JSON_DEPTH)


def load_json_file(path: str) -> Any:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_JSON_IMPORT_BYTES + 1)
    if len(raw) > MAX_JSON_IMPORT_BYTES:
        raise ValueError("JSON input exceeds size limit of %d bytes" % MAX_JSON_IMPORT_BYTES)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("JSON input is not valid UTF-8") from exc
    return load_json_text(text)


def parse_url_list_file(path: str) -> List[str]:
    out: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not is_http_url(line):
                raise ValueError("Invalid URL in URL list: %r" % (line,))
            out.append(strip_url_fragment_keep_query(line))
    return out


def merge_json_inputs(paths: List[str]) -> Dict[str, Any]:
    """Load --json-file inputs by content and merge them into pipeline inputs."""
    merged: Dict[str, Any] = {
        "seeds": [], "scope_hosts": [], "scope_include_subdomains": None,
        "config": {}, "custom_rules": [], "rule_errors": [], "suppressions": [],
        "import_errors": [], "har_bundle_urls": [], "preloaded": [],
        "findings_import": None, "kinds": [],
    }
    from ..analyze.rules import validate_custom_rules

    for path in paths:
        try:
            obj = load_json_file(path)
        except (OSError, ValueError) as exc:
            merged["import_errors"].append("%s: %s" % (path, exc))
            continue
        kind = detect_json_kind(obj)
        merged["kinds"].append({"path": path, "kind": kind})
        try:
            if kind == "scope":
                sc = Scope.from_json_obj(obj)
                for rule in sc.rules:
                    entry = ("*." if rule.wildcard else "") + rule.host
                    if rule.port is not None:
                        entry += ":%d" % rule.port
                    merged["scope_hosts"].append(entry)
                if "include_subdomains" in obj:
                    merged["scope_include_subdomains"] = bool(obj["include_subdomains"])
            elif kind == "seed_urls":
                merged["seeds"].extend(parse_seed_json(obj))
            elif kind == "har":
                har = parse_har_obj(obj)
                merged["har_bundle_urls"].extend(har["bundle_urls"])
                merged["preloaded"].extend(har["preloaded"])
                merged["import_errors"].extend("%s: %s" % (path, e) for e in har.get("errors", []))
            elif kind == "scan_config":
                cfg, errs = parse_scan_config_json(obj)
                merged["config"].update(cfg)
                merged["import_errors"].extend("%s: %s" % (path, e) for e in errs)
            elif kind == "custom_rules":
                rules, errs = validate_custom_rules(obj)
                merged["custom_rules"].extend(rules)
                merged["rule_errors"].extend("%s: %s" % (path, e) for e in errs)
            elif kind == "suppressions":
                sup, errs = parse_suppressions_json(obj)
                merged["suppressions"].extend(sup)
                merged["import_errors"].extend("%s: %s" % (path, e) for e in errs)
            elif kind == "findings":
                merged["findings_import"] = parse_findings_import(obj)
            else:
                merged["import_errors"].append("%s: unrecognized JSON input type" % path)
        except ValueError as exc:
            merged["import_errors"].append("%s: %s" % (path, exc))
    return merged
