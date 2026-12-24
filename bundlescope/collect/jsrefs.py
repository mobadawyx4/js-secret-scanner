"""Discover script, JSON, manifest, chunk and source-map references inside JS."""
from __future__ import annotations

import base64
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from ..core import jslex
from ..core.urlutil import path_extension, resolve_url

_SCRIPT_EXT = (".js", ".mjs", ".cjs")
_JSON_EXT = (".json", ".webmanifest")
_CALL_PATTERNS = [
    ("script", re.compile(r"\bimport\s*\(\s*(['\"])((?:\\.|(?!\1).){1,500})\1\s*\)")),
    ("worker_url", re.compile(r"new\s+(?:Shared)?Worker\s*\(\s*new\s+URL\s*\(\s*(['\"])((?:\\.|(?!\1).){1,500})\1\s*,\s*import\.meta\.url", re.S)),
    ("worker", re.compile(r"new\s+(?:Shared)?Worker\s*\(\s*(['\"])((?:\\.|(?!\1).){1,500})\1")),
    ("sw", re.compile(r"serviceWorker\s*\.\s*register\s*\(\s*(['\"])((?:\\.|(?!\1).){1,500})\1")),
]
_IMPORT_SCRIPTS_RE = re.compile(r"\bimportScripts\s*\(([^)]{1,2000})\)", re.S)
_MAP_RE = re.compile(r"(?://[#@]\s*sourceMappingURL=([^\s'\"*]+))|(?:/\*[#@]\s*sourceMappingURL=([^\s'\"*]+?)\s*\*/)")
_MAP_DATA_RE = re.compile(r"^data:application/json(?:;charset=[^;,]+)?;base64,([A-Za-z0-9+/=\s]+)$", re.I)
_CHUNK_FN_RE = re.compile(
    r"\.u\s*=\s*(?:function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{|\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*\{?)"
)
_PUBLIC_PATH_RE = re.compile(r"(?:\.p|publicPath)\s*=\s*(['\"])([^'\"]{0,300})\1")
_OBJ_PAIR_RE = re.compile(
    r"(?:([A-Za-z_$][\w$]*)|'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\")\s*:\s*(?:'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\")"
)


def _path_ok(ref: str) -> bool:
    ref = ref.strip()
    if not ref or len(ref) > 500:
        return False
    if any(c.isspace() for c in ref):
        return False
    low = ref.lower()
    if low.startswith(("data:", "javascript:", "blob:", "mailto:", "#")):
        return False
    return True


def _classify_ref(ref: str) -> Optional[str]:
    if not _path_ok(ref):
        return None
    ref_nohash = ref.split("#", 1)[0]
    path = urlsplit(ref_nohash).path.lower()
    base = path.rsplit("/", 1)[-1]
    if base.endswith(_SCRIPT_EXT):
        # Path-like only; bare library names inside arbitrary strings are not fetched.
        if ref.startswith(("./", "../", "/", "http://", "https://")) or "/" in ref_nohash:
            return "script"
        return None
    if base.endswith(_JSON_EXT) or base.endswith(".map"):
        if ref.startswith(("./", "../", "/", "http://", "https://")) or "/" in ref_nohash:
            if base.endswith(".map"):
                return "map"
            if "manifest" in base or base.endswith(".webmanifest") or "/.vite/" in "/" + ref_nohash:
                return "manifest"
            return "json"
    return None


def _strip_chunk_expr(src: str, start: int) -> str:
    """Extract the returned expression from a webpack chunk-filename function."""
    chunk = src[start:start + 3000]
    m = re.search(r"\breturn\b", chunk)
    if m:
        expr = chunk[m.end():]
    else:
        expr = chunk.lstrip()
        if expr.startswith("{"):
            expr = expr[1:]
    # Stop at a top-level semicolon or closing brace.
    depth = 0
    quote = ""
    esc = False
    out: List[str] = []
    for ch in expr:
        if quote:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "'\"`":
            quote = ch
            out.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == ";" and depth == 0:
            break
        out.append(ch)
    return "".join(out).strip()


class _ExprParser:
    """Tiny constant-expression evaluator for webpack chunk templates."""

    def __init__(self, expr: str, var: str, chunk_id: str):
        self.tokens = list(jslex.tokenize(expr))[:400]
        self.i = 0
        self.env = {var: chunk_id}

    def peek(self) -> Optional[jslex.Token]:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self) -> Optional[jslex.Token]:
        t = self.peek()
        if t is not None:
            self.i += 1
        return t

    def parse(self):
        return self.parse_or()

    def parse_or(self):
        left = self.parse_sum()
        while True:
            t = self.peek()
            if t and t.kind == "punct" and t.value == "||":
                self.take()
                right = self.parse_sum()
                left = left if left not in (None, "", False) else right
            else:
                return left

    def parse_sum(self):
        left = self.parse_atom()
        while True:
            t = self.peek()
            if t and t.kind == "punct" and t.value == "+":
                self.take()
                right = self.parse_atom()
                if isinstance(left, (str, int, float)) and isinstance(right, (str, int, float)):
                    left = str(left) + str(right)
                else:
                    return None
            else:
                return left

    def _postfix(self, value):
        while True:
            t = self.peek()
            if t and t.kind == "punct" and t.value == "[":
                self.take()
                key = self.parse_or()
                close = self.take()
                if not close or close.value != "]":
                    return None
                if isinstance(value, dict) and isinstance(key, str):
                    value = value.get(key)
                else:
                    return None
            else:
                return value

    def parse_atom(self):
        t = self.take()
        if t is None:
            return None
        if t.kind in ("string", "template"):
            return self._postfix(t.value)
        if t.kind == "number":
            return self._postfix(t.value.replace("_", ""))
        if t.kind == "ident":
            return self._postfix(self.env.get(t.value))
        if t.kind == "punct" and t.value == "(":
            val = self.parse_or()
            close = self.take()
            if not close or close.value != ")":
                return None
            return self._postfix(val)
        if t.kind == "punct" and t.value == "{":
            obj = {}
            while True:
                k = self.peek()
                if k and k.kind == "punct" and k.value == "}":
                    self.take()
                    break
                key_tok = self.take()
                if key_tok is None:
                    return None
                key = key_tok.value
                colon = self.take()
                if not colon or colon.value != ":":
                    return None
                obj[str(key)] = self.parse_or()
                sep = self.peek()
                if sep and sep.value == ",":
                    self.take()
                elif sep and sep.value == "}":
                    self.take()
                    break
                else:
                    return None
            return self._postfix(obj)
        return None


def _chunk_urls(source: str, base_url: str, public_path: str) -> List[str]:
    urls: List[str] = []
    for m in _CHUNK_FN_RE.finditer(source):
        var = m.group(1) or m.group(2) or "e"
        expr = _strip_chunk_expr(source, m.end())
        if not expr:
            continue
        keys: List[str] = []
        for om in re.finditer(r"\{([^{}]{1,2000})\}", expr):
            for pm in _OBJ_PAIR_RE.finditer(om.group(1)):
                k = pm.group(1) or pm.group(2) or pm.group(3)
                if k is not None and k not in keys:
                    keys.append(k)
        if not keys:
            continue
        for key in keys[:500]:
            try:
                val = _ExprParser(expr, var, key).parse()
            except Exception:
                val = None
            if not isinstance(val, str):
                continue
            val = val.strip()
            if not val or any(c.isspace() for c in val):
                continue
            path = urlsplit(val).path.lower()
            if not path.endswith(_SCRIPT_EXT):
                continue
            if val.startswith(("http://", "https://", "/")):
                full = resolve_url(base_url, val)
            elif public_path:
                if public_path.startswith(("http://", "https://")):
                    base = public_path if public_path.endswith("/") else public_path + "/"
                    full = resolve_url(base, val.lstrip("/"))
                elif public_path.startswith("/"):
                    full = resolve_url(base_url, public_path.rstrip("/") + "/" + val.lstrip("/"))
                else:
                    full = resolve_url(base_url, public_path.rstrip("/") + "/" + val.lstrip("/"))
            else:
                full = resolve_url(base_url, val)
            if full and full not in urls:
                urls.append(full)
    return urls


def extract_js_references(source: str, base_url: str) -> Dict[str, object]:
    scripts: List[str] = []
    jsons: List[str] = []
    manifests: List[str] = []
    maps: List[str] = []
    inline_maps: List[Tuple[str, bytes]] = []

    def add(target: List[str], url: str) -> None:
        if url and url not in target:
            target.append(url)

    for _kind, pat in _CALL_PATTERNS:
        for m in pat.finditer(source):
            ref = m.group(2)
            try:
                ref = bytes(ref, "utf-8").decode("unicode_escape")
            except Exception:
                pass
            add(scripts, resolve_url(base_url, ref))
    for m in _IMPORT_SCRIPTS_RE.finditer(source):
        for q in re.finditer(r"(['\"])((?:\\.|(?!\1).){1,500})\1", m.group(1)):
            add(scripts, resolve_url(base_url, q.group(2)))

    public_path = ""
    pm = _PUBLIC_PATH_RE.search(source)
    if pm:
        public_path = pm.group(2)
    for u in _chunk_urls(source, base_url, public_path):
        add(scripts, u)

    for tok in jslex.tokenize(source):
        if tok.kind not in ("string", "template"):
            continue
        ref = tok.value.strip()
        kind = _classify_ref(ref)
        if not kind:
            continue
        url = resolve_url(base_url, ref)
        if not url:
            continue
        if kind == "script":
            add(scripts, url)
        elif kind == "map":
            add(maps, url)
        elif kind == "manifest":
            add(manifests, url)
        elif kind == "json":
            add(jsons, url)

    for m in _MAP_RE.finditer(source):
        ref = (m.group(1) or m.group(2) or "").strip()
        if not ref:
            continue
        dm = _MAP_DATA_RE.match(ref.replace("\n", "").replace("\r", ""))
        if dm:
            try:
                raw = base64.b64decode(dm.group(1), validate=False)
                inline_maps.append((base_url + "#inline-sourcemap-%d" % (len(inline_maps) + 1), raw))
            except Exception:
                pass
        else:
            add(maps, resolve_url(base_url, ref))

    # A source map URL is a .map target even if it carries a query string.
    return {
        "scripts": scripts,
        "jsons": jsons,
        "manifests": manifests,
        "maps": maps,
        "inline_maps": inline_maps,
    }
