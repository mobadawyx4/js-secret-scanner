"""Candidate extraction from JS token streams and JSON trees."""
from __future__ import annotations

import json
import re
from collections import deque
from typing import Any, Deque, Dict, Iterable, Iterator, List, Optional, Tuple

from ..core import jslex
from ..core.values import decode_base64_blob, decode_hex_blob
from ..models import Candidate, safe_json_loads

_CONTEXT_RADIUS = 140
_SENSITIVE_CTX = re.compile(r"secret|token|key|password|passwd|auth|credential|api|env|config|firebase|aws|jwt|webhook|signing", re.I)
_DECODED_HINT = re.compile(r"sk_live_|sk_test_|rk_live_|whsec_|AIza|AKIA|BEGIN [A-Z ]*PRIVATE KEY|https?://|eyJ[A-Za-z0-9_-]{8,}\.|password|secret|token|api[_-]?key", re.I)

_FROMCHAR_RE = re.compile(
    r"String\.(?:fromCharCode|fromCodePoint)\s*\(\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+)){0,4999})\s*\)"
)
_CHARARR_RE = re.compile(
    r"\[\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+)){2,4999})\s*\]\s*\.map\s*\(\s*"
    r"(?:function\s*\(?\s*\w*\s*\)?|\(?\s*\w+\s*\)?\s*=>)\s*\{?\s*(?:return\s+)?String\.fromCharCode\s*\(\s*\w+\s*\)",
    re.S,
)


class _TokenStream:
    def __init__(self, it: Iterator[jslex.Token]):
        self.it = it
        self.buf: Deque[jslex.Token] = deque()
        self.done = False

    def peek(self, index: int = 0) -> Optional[jslex.Token]:
        while len(self.buf) <= index and not self.done:
            try:
                self.buf.append(next(self.it))
            except StopIteration:
                self.done = True
                break
        return self.buf[index] if index < len(self.buf) else None

    def pop(self) -> Optional[jslex.Token]:
        t = self.peek(0)
        if t is not None:
            self.buf.popleft()
        return t


def _flatten(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def make_context(source: str, start: int, end: int, radius: int = _CONTEXT_RADIUS) -> str:
    prefix = source[max(0, start - radius):start]
    suffix = source[end:end + 90]
    return _flatten(prefix) + " [VALUE] " + _flatten(suffix)


def _decoded_candidates(value: str, ctx: str, source: str, line: int, col: int,
                        origin_base: str = "literal") -> List[Candidate]:
    out: List[Candidate] = []
    if len(value) < 16 or len(value) > 800_000:
        return out
    sensitive_ctx = bool(_SENSITIVE_CTX.search(ctx))
    blobs: List[Tuple[str, str]] = []
    if re.match(r"^[A-Za-z0-9+/_-]{16,}={0,2}$", value):
        blobs.extend(decode_base64_blob(value))
    if re.match(r"^(?:0x)?[0-9a-fA-F]{16,}$", value):
        blobs.extend(decode_hex_blob(value))
    for decoded, label in blobs[:3]:
        if not (sensitive_ctx or _DECODED_HINT.search(decoded)):
            continue
        origin = label if origin_base == "literal" else origin_base + "+" + label
        out.append(Candidate(value=decoded, source=source, line=line, column=col,
                             context=ctx, origin=origin, derived=True))
    return out


def _charcode_candidates(source: str, source_name: str) -> List[Candidate]:
    out: List[Candidate] = []
    seen: List[Tuple[int, int]] = []
    count = 0
    for regex in (_FROMCHAR_RE, _CHARARR_RE):
        for m in regex.finditer(source):
            if any(a <= m.start() < b for a, b in seen):
                continue
            count += 1
            if count > 2000:
                return out
            nums = re.findall(r"0[xX][0-9a-fA-F]+|\d+", m.group(1))
            if len(nums) > 5000:
                continue
            try:
                chars = []
                for n in nums:
                    cp = int(n, 16) if n.lower().startswith("0x") else int(n, 10)
                    if cp < 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                        raise ValueError
                    chars.append(chr(cp))
                value = "".join(chars)
            except (ValueError, OverflowError):
                continue
            if len(value) < 3 or len(value) > 50_000:
                continue
            line = source.count("\n", 0, m.start()) + 1
            last_nl = source.rfind("\n", 0, m.start())
            col = m.start() - last_nl
            ctx = make_context(source, m.start(), m.end())
            seen.append((m.start(), m.end()))
            origin = "charcode" if regex is _FROMCHAR_RE else "charcode-array"
            out.append(Candidate(value=value, source=source_name, line=line, column=col,
                                 context=ctx, origin=origin, derived=True))
            out.extend(_decoded_candidates(value, ctx, source_name, line, col, origin_base=origin))
    return out


def _emit_value(value: str, source_name: str, line: int, col: int, ctx: str,
                origin: str, key_path: str = "") -> List[Candidate]:
    out: List[Candidate] = []
    if not value or len(value) < 3:
        return out
    stripped = value.strip()
    if len(stripped) > 3 and stripped[0] in "{[" and len(stripped) <= 300_000:
        try:
            obj = safe_json_loads(stripped, max_bytes=300_000, max_depth=40)
        except ValueError:
            obj = None
        if isinstance(obj, (dict, list)):
            out.extend(extract_json_candidates(obj, source_name, line_override=line, col_override=col,
                                               origin="json-in-js"))
            return out
    if len(value) <= 20_000 or "-----BEGIN" in value or "service_account" in value:
        out.append(Candidate(value=value, source=source_name, line=line, column=col,
                             context=ctx, origin=origin, key_path=key_path))
        out.extend(_decoded_candidates(value, ctx, source_name, line, col))
    return out


def _usable_literal(tok: jslex.Token) -> bool:
    # Our tokenizer stores template quasis without interpolation markers; do not
    # glue quasis into a fake literal when an expression was present.
    return not (tok.kind == "template" and "${" in tok.raw)


def extract_js_candidates(source: str, source_name: str) -> List[Candidate]:
    out: List[Candidate] = []
    stream = _TokenStream(jslex.tokenize(source))
    prev_sig = ""
    while True:
        tok = stream.peek()
        if tok is None:
            break
        if tok.kind in ("string", "template") and _usable_literal(tok):
            nxt = stream.peek(1)
            is_object_key = bool(nxt is not None and nxt.kind == "punct" and nxt.value == ":" and prev_sig != "?")
            stream.pop()
            if is_object_key:
                prev_sig = ":"
                continue
            parts = [tok.value]
            end = tok.end
            count = 1
            while True:
                plus = stream.peek(0)
                nxt2 = stream.peek(1)
                if plus is not None and plus.kind == "punct" and plus.value == "+" and \
                        nxt2 is not None and nxt2.kind in ("string", "template") and _usable_literal(nxt2):
                    stream.pop()
                    stream.pop()
                    parts.append(nxt2.value)
                    end = nxt2.end
                    count += 1
                else:
                    break
            value = "".join(parts)
            ctx = make_context(source, tok.start, end)
            origin = "concat" if count > 1 else ("template" if tok.kind == "template" else "literal")
            out.extend(_emit_value(value, source_name, tok.line, tok.col, ctx, origin))
            prev_sig = "value"
        else:
            t = stream.pop()
            prev_sig = t.value if t.kind == "punct" else "^"
    out.extend(_charcode_candidates(source, source_name))
    return out


def _json_path(parent: str, key: Any) -> str:
    if isinstance(key, int):
        return "%s[%d]" % (parent, key)
    k = str(key)
    if re.match(r"^[A-Za-z_$][\w$]*$", k):
        return parent + "." + k
    return parent + "[" + json.dumps(k, ensure_ascii=False) + "]"


def extract_json_candidates(obj: Any, source_name: str, line_override: int = 0,
                            col_override: int = 0, origin: str = "json") -> List[Candidate]:
    out: List[Candidate] = []
    node_budget = [200000]

    def walk(node: Any, path: str, siblings: List[str], depth: int) -> None:
        if depth > 80 or node_budget[0] <= 0:
            return
        node_budget[0] -= 1
        if isinstance(node, dict):
            keys = [str(k) for k in list(node.keys())[:12]]
            for k, v in node.items():
                node_budget[0] -= 1
                if node_budget[0] <= 0:
                    return
                walk(v, _json_path(path, k), keys, depth + 1)
        elif isinstance(node, list):
            for i, v in enumerate(node[:5000]):
                walk(v, _json_path(path, i), [], depth + 1)
        elif isinstance(node, str):
            value = node
            if len(value) < 3:
                return
            if len(value) > 200_000 and not ("-----BEGIN" in value or "service_account" in value):
                return
            ctx = "JSON path %s; sibling keys: %s; [VALUE]" % (path, ", ".join(siblings[:12]))
            line = line_override or 1
            col = col_override or 1
            out.append(Candidate(value=value, source=source_name, line=line, column=col,
                                 context=ctx, origin=origin, key_path=path))
            out.extend(_decoded_candidates(value, ctx, source_name, line, col))
            # JSON strings that themselves contain JSON (e.g. env/config blobs).
            stripped = value.strip()
            if len(stripped) > 3 and stripped[0] in "{[" and len(stripped) <= 200_000:
                try:
                    inner = safe_json_loads(stripped, max_bytes=200_000, max_depth=40)
                except ValueError:
                    inner = None
                if isinstance(inner, (dict, list)):
                    walk(inner, path, siblings, depth + 1)
        elif isinstance(node, bool):
            # Feature-flag-style booleans are candidates only when their key looks flag-like.
            if re.search(r"feature[_-]?flag|feature[_-]?toggle|flags?|toggle|rollout|experiment", path, re.I):
                out.append(Candidate(value="true" if node else "false", source=source_name,
                                     line=line_override or 1, column=col_override or 1,
                                     context="JSON path %s; [VALUE]" % path, origin=origin,
                                     key_path=path))

    walk(obj, "$", [], 0)
    return out
