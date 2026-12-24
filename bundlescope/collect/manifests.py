"""Asset/build manifest JSON reference extraction."""
from __future__ import annotations

import json
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from ..core.urlutil import resolve_url

_SCRIPT_EXT = (".js", ".mjs", ".cjs")


def manifest_base(manifest_url: str) -> str:
    p = urlsplit(manifest_url)
    marker = "/.vite/"
    if marker in p.path:
        prefix = p.path.split(marker, 1)[0]
        return "%s://%s%s/" % (p.scheme, p.netloc, prefix.rstrip("/"))
    return urljoin(manifest_url, "./")


def _add(lst: List[str], url: str) -> None:
    if url and url not in lst:
        lst.append(url)


def classify_manifest_value(value: str, base: str) -> List[tuple]:
    out = []
    v = value.strip()
    if not v or len(v) > 600 or any(c.isspace() for c in v):
        return out
    low = v.lower()
    if low.startswith(("data:", "javascript:", "blob:", "mailto:", "#")):
        return out
    path = urlsplit(v).path.lower()
    base_name = path.rsplit("/", 1)[-1]
    if base_name.endswith(_SCRIPT_EXT):
        if v.startswith(("./", "../", "/", "http://", "https://")) or "/" in v or base_name.endswith(_SCRIPT_EXT):
            out.append(("script", resolve_url(base, v)))
    elif base_name.endswith(".map"):
        out.append(("map", resolve_url(base, v)))
    elif base_name.endswith((".json", ".webmanifest")):
        kind = "manifest" if "manifest" in base_name or base_name.endswith(".webmanifest") else "json"
        out.append((kind, resolve_url(base, v)))
    return out


def extract_manifest_refs(obj: Any, manifest_url: str) -> Dict[str, List[str]]:
    refs: Dict[str, List[str]] = {"scripts": [], "jsons": [], "maps": [], "manifests": []}
    base = manifest_base(manifest_url)
    seen = set()

    def walk(node: Any, depth: int) -> None:
        if depth > 40:
            return
        if isinstance(node, str):
            if node in seen:
                return
            seen.add(node)
            for kind, url in classify_manifest_value(node, base):
                if kind == "script":
                    _add(refs["scripts"], url)
                elif kind == "map":
                    _add(refs["maps"], url)
                elif kind == "json":
                    _add(refs["jsons"], url)
                elif kind == "manifest":
                    _add(refs["manifests"], url)
        elif isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
        elif isinstance(node, dict):
            for val in node.values():
                walk(val, depth + 1)

    walk(obj, 0)
    return refs


def parse_manifest_text(text: str) -> Any:
    return json.loads(text)
