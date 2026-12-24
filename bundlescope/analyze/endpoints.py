"""Endpoint, parameter, auth-hint and GraphQL extraction."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from ..models import Endpoint
from ..core import jslex
from ..core.urlutil import normalize_url
from .candidates import _TokenStream

_STATIC_EXT = (
    ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".html", ".htm", ".txt",
    ".xml", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".wasm",
)
_ABS_RE = re.compile(r"^(?:https?|wss?)://[^\s\"'<>\\]+$", re.I)
_REL_RE = re.compile(r"^/[A-Za-z0-9_\-./{}~%:@!$&'()*+,;=?]+$")
_PLACEHOLDER_RE = re.compile(r"\$\{[^}]{0,80}\}")
_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_METHOD_INFIX_RE = re.compile(r"\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$", re.I)
_XHR_OPEN_RE = re.compile(r"\.open\s*\(\s*['\"](\w+)['\"]\s*,\s*$", re.I)
_JQ_CALL_RE = re.compile(r"\$\.(get|post|getJSON)\s*\(\s*$", re.I)
_FETCH_RE = re.compile(r"\bfetch\s*\(\s*$")
_AXIOS_CALL_RE = re.compile(r"\baxios\s*\(\s*$")
_BEACON_RE = re.compile(r"\bsendBeacon\s*\(\s*$")
_WS_RE = re.compile(r"\bnew\s+WebSocket\s*\(\s*$")
_AXIOS_METHOD_RE = re.compile(r"axios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$", re.I)
_OBJECT_KEY_RE = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_$][\w$]*)["']?\s*:""")
_AUTH_HEADER_RE = re.compile(
    r"""["']?(Authorization|X-API-Key|X-Auth-Token|Api-Key|X-CSRF-Token|X-Access-Token|Cookie|Proxy-Authorization)["']?\s*:""",
    re.I,
)
_GQL_OP_RE = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_]\w*)?\s*(?:\(([^)]{0,500})\))?\s*\{"
)
_URL_KEY_RE = re.compile(
    r"(?:^|_)(?:url|uri|endpoint|path|route)$|base_?url|graphql_?(?:endpoint|url)|gql_?endpoint|api_?(?:base|endpoint|url)$",
    re.I,
)
_API_PATH_RE = re.compile(
    r"^/(?:api|rest|graphql|gql|v\d+|oauth|auth|webhook|internal|__debug|actuator|\.well-known)(?:/|$)", re.I
)
_SECRETISH_VALUE_RE = re.compile(
    r"^(?:sk_|rk_|pk_|whsec_|AIza|AKIA|ASIA|eyJ|Bearer\s|Basic\s|postgres|mysql|mongodb|redis|amqps?)", re.I
)
_IMPORT_CALL_RE = re.compile(r"(?:^|[^\w.$])(?:import|require|importScripts)\s*\(\s*$")


def _is_static_path(path: str) -> bool:
    low = path.lower()
    if any(low.endswith(ext) for ext in _STATIC_EXT):
        return True
    if any(seg in low for seg in ("/_next/static/", "/static/", "/assets/", "/node_modules/")):
        return True
    return False


def _normalize_endpoint_text(text: str, allow_bare_relative: bool = False) -> Tuple[str, str]:
    """Return (endpoint_without_query_fragment, raw_text) or ('', '')."""
    if not text:
        return "", ""
    t = text.strip()
    if len(t) < 2 or len(t) > 2000 or any(c.isspace() for c in t):
        return "", ""
    low = t.lower()
    if low.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:", "file:", "#")):
        return "", ""
    if t.startswith("//"):
        return "", ""
    lookup = t
    if lookup.lower().startswith(("http://", "https://", "ws://", "wss://")):
        if not _ABS_RE.match(lookup):
            return "", ""
        p = urlsplit(lookup)
        if not p.hostname or p.username is not None or p.password is not None:
            return "", ""
        if _is_static_path(p.path):
            return "", ""
        endpoint = "%s://%s%s" % (p.scheme.lower(), p.netloc.lower(), (p.path or "/"))
        return endpoint, lookup
    if _REL_RE.match(lookup):
        path = lookup.split("?", 1)[0].split("#", 1)[0]
        if not path or path == "/" or path.startswith("//") or _is_static_path(path):
            return "", ""
        if path.count("/") == 1 and "." in path and not path.startswith("/."):
            # "/foo" is valid; "/foo.bar" with a non-static extension is still allowed.
            pass
        return path, lookup
    if allow_bare_relative and not _SECRETISH_VALUE_RE.match(lookup) and \
            re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_./{}~%:@!$&'()*+,;=-]*)?$", lookup):
        first = lookup.split("/", 1)[0]
        if "://" not in lookup and not _is_static_path(lookup.split("?", 1)[0]) and \
                "." not in first and "_" not in first and len(first) <= 40:
            path = lookup.split("?", 1)[0].split("#", 1)[0]
            return "/" + path.lstrip("/"), lookup
    return "", ""


def _query_params(text: str) -> List[str]:
    if "?" not in text:
        return []
    q = text.split("?", 1)[1].split("#", 1)[0]
    out: List[str] = []
    for part in q.split("&"):
        if not part:
            continue
        key = part.split("=", 1)[0].strip()
        if key and re.match(r"^[A-Za-z_$\[][\w$.\-\[\]]{0,80}$", key) and key not in out:
            out.append(key)
    return out


def _suffix_keys(snippet: str) -> List[str]:
    out: List[str] = []
    for m in _OBJECT_KEY_RE.finditer(snippet):
        k = m.group(1)
        if k not in out and k not in ("true", "false", "null"):
            out.append(k)
    return out[:40]


def _body_and_query_from_suffix(suffix: str) -> Tuple[List[str], List[str]]:
    body: List[str] = []
    query: List[str] = []
    win = suffix[:650]
    for m in re.finditer(r"body\s*:\s*JSON\.stringify\s*\(\s*\{([^{}]{0,800})\}", win, re.S):
        body.extend(k for k in _suffix_keys(m.group(1)) if k not in body)
    for m in re.finditer(r"body\s*:\s*\{([^{}]{0,800})\}", win, re.S):
        body.extend(k for k in _suffix_keys(m.group(1)) if k not in body)
    for m in re.finditer(r"new\s+URLSearchParams\s*\(\s*\{([^{}]{0,800})\}", win, re.S):
        body.extend(k for k in _suffix_keys(m.group(1)) if k not in body)
    for m in re.finditer(r"params\s*:\s*\{([^{}]{0,800})\}", win, re.S):
        query.extend(k for k in _suffix_keys(m.group(1)) if k not in query)
    for m in re.finditer(r"data\s*:\s*\{([^{}]{0,800})\}", win, re.S):
        body.extend(k for k in _suffix_keys(m.group(1)) if k not in body)
    # axios.post(url, { ... }) second argument
    m = re.match(r"\s*,\s*\{([^{}]{0,800})\}", win, re.S)
    if m:
        body.extend(k for k in _suffix_keys(m.group(1)) if k not in body)
    return body[:50], query[:50]


def _auth_hints(suffix: str) -> List[str]:
    out: List[str] = []
    for m in _AUTH_HEADER_RE.finditer(suffix[:500]):
        name = m.group(1)
        canonical = {
            "authorization": "Authorization", "x-api-key": "X-API-Key", "x-auth-token": "X-Auth-Token",
            "api-key": "Api-Key", "x-csrf-token": "X-CSRF-Token", "x-access-token": "X-Access-Token",
            "cookie": "Cookie", "proxy-authorization": "Proxy-Authorization",
        }[name.lower()]
        if canonical == "Authorization" and re.search(r"authorization[\"']?\s*:\s*[`\"']Bearer", suffix[:500], re.I):
            canonical = "Authorization: Bearer"
        if canonical not in out:
            out.append(canonical)
    return out


def _call_suffix(source: str, end: int, limit: int = 900) -> str:
    """Return the source window belonging to the current expression/call.

    Truncating at the first top-level statement semicolon prevents a URL literal
    from borrowing method/body/header context from the next function call.
    """
    win = source[end:end + limit]
    depth = 0
    in_str = ""
    esc = False
    for i, ch in enumerate(win):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            continue
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            if depth == 0:
                return win[:i + 1]
            depth -= 1
        elif ch == ";" and depth == 0:
            return win[:i + 1]
    return win


def _method_from_call(prefix: str, suffix: str) -> Tuple[str, bool]:
    websocket = bool(_WS_RE.search(prefix))
    method = ""
    m = _XHR_OPEN_RE.search(prefix)
    if m:
        method = m.group(1).upper()
    if not method:
        m = _AXIOS_METHOD_RE.search(prefix)
        if m:
            method = m.group(1).upper()
    if not method:
        m = _METHOD_INFIX_RE.search(prefix)
        if m:
            method = m.group(1).upper()
    if not method:
        m = _JQ_CALL_RE.search(prefix)
        if m:
            method = "GET" if m.group(1).lower() in ("get", "getjson") else "POST"
    if not method and _BEACON_RE.search(prefix):
        method = "POST"
    if not method and (_FETCH_RE.search(prefix) or _AXIOS_CALL_RE.search(prefix) or websocket):
        # fetch defaults to GET; axios({url}) defaults to GET.
        method = "GET"
    win = suffix[:400]
    m = re.search(r"\bmethod\s*:\s*['\"]([A-Za-z]+)['\"]", win, re.I)
    if not m:
        m = re.search(r"\btype\s*:\s*['\"]([A-Za-z]+)['\"]", win, re.I)
    if m and m.group(1).upper() in _HTTP_METHODS:
        method = m.group(1).upper()
    return method, websocket


def _graphql_info(text: str) -> Optional[Dict[str, Any]]:
    m = _GQL_OP_RE.search(text)
    if not m:
        return None
    # Require field-like body syntax to avoid flagging prose containing "query ... {".
    body = text[m.end():m.end() + 2000]
    if not re.match(r"\s*[A-Za-z_][\w]*\s*(?:\(|\{)", body):
        return None
    op_type = m.group(1)
    name = m.group(2) or ""
    var_blob = m.group(3) or ""
    variables = []
    for vm in re.finditer(r"\$([A-Za-z_]\w*)\s*:", var_blob):
        if vm.group(1) not in variables:
            variables.append(vm.group(1))
    return {"type": op_type, "name": name, "variables": variables}


def _iter_js_url_expressions(source: str):
    """Yield (text, start, end, line, col) for URL-shaped literal/concat expressions."""
    stream = _TokenStream(jslex.tokenize(source))
    while True:
        tok = stream.peek()
        if tok is None:
            break
        if tok.kind not in ("string", "template"):
            stream.pop()
            continue
        if tok.kind == "template" and "${" in tok.raw:
            raw = tok.raw[1:-1] if tok.raw.endswith("`") else tok.raw[1:]
            text = _PLACEHOLDER_RE.sub(lambda mm: "{%s}" % (re.sub(r"\W+", "", mm.group(0)[2:-1]) or "param"), raw)
        else:
            text = tok.value
        stream.pop()
        end = tok.end
        while True:
            plus = stream.peek(0)
            nxt = stream.peek(1)
            if plus is not None and plus.kind == "punct" and plus.value == "+" and nxt is not None:
                if nxt.kind in ("string", "template"):
                    stream.pop()
                    stream.pop()
                    if nxt.kind == "template" and "${" in nxt.raw:
                        raw = nxt.raw[1:-1] if nxt.raw.endswith("`") else nxt.raw[1:]
                        text += _PLACEHOLDER_RE.sub("{param}", raw)
                    else:
                        text += nxt.value
                    end = nxt.end
                elif nxt.kind == "ident":
                    stream.pop()
                    stream.pop()
                    text += "{%s}" % nxt.value[:40]
                    end = nxt.end
                else:
                    break
            else:
                break
        yield text, tok.start, end, tok.line, tok.col


def _merge_endpoints(eps: List[Endpoint]) -> List[Endpoint]:
    merged: Dict[Tuple[str, str, str], Endpoint] = {}
    for e in eps:
        key = e.key()
        cur = merged.get(key)
        if cur is None:
            merged[key] = e
            continue
        for attr in ("query_params", "body_params", "auth_hints", "graphql_variables"):
            vals = getattr(cur, attr)
            for v in getattr(e, attr):
                if v not in vals:
                    vals.append(v)
        cur.websocket = cur.websocket or e.websocket
        cur.confidence = max(cur.confidence, e.confidence)

    def sort_key(e: Endpoint):
        return (e.endpoint, e.method, e.graphql_operation)

    return sorted(merged.values(), key=sort_key)


def extract_js_endpoints(source: str, source_name: str) -> List[Endpoint]:
    raw: List[Endpoint] = []
    graphql_items: List[Tuple[Dict[str, Any], str, int, int, str]] = []
    all_literal_texts: List[str] = []

    for text, start, end, line, col in _iter_js_url_expressions(source):
        if len(text) <= 2000:
            all_literal_texts.append(text)
        prefix = source[max(0, start - 120):start]
        suffix = _call_suffix(source, end)
        gql = _graphql_info(text) if len(text) <= 20000 else None
        if gql:
            graphql_items.append((gql, text, line, col, prefix + " " + suffix))
            # A GraphQL query string itself is not a URL, but continue to inspect it only for GQL.
        if _IMPORT_CALL_RE.search(prefix) or _IMPORT_CALL_RE.search(source[max(0, start - 160):start]):
            continue
        ep, lookup = _normalize_endpoint_text(text, allow_bare_relative=False)
        if not ep:
            continue
        method, websocket = _method_from_call(prefix, suffix)
        call_conf = 0.9 if (_METHOD_INFIX_RE.search(prefix) or _XHR_OPEN_RE.search(prefix) or _FETCH_RE.search(prefix)
                            or _AXIOS_METHOD_RE.search(prefix) or _AXIOS_CALL_RE.search(prefix)
                            or _JQ_CALL_RE.search(prefix) or _BEACON_RE.search(prefix) or _WS_RE.search(prefix)) else 0.6
        path_only = urlsplit(ep).path if ep.startswith(("http://", "https://", "ws://", "wss://")) else ep
        if call_conf < 0.9 and not gql:
            # Without a fetch/XHR/WebSocket call site, keep only API-looking paths or
            # absolute external URLs; arbitrary script/redirect literals are not endpoints.
            if not (_API_PATH_RE.search(path_only) or ep.startswith(("http://", "https://", "ws://", "wss://"))):
                continue
        qparams = _query_params(lookup)
        bparams, extra_q = _body_and_query_from_suffix(suffix) if call_conf >= 0.9 else ([], [])
        for q in extra_q:
            if q not in qparams:
                qparams.append(q)
        hints = _auth_hints(suffix) if call_conf >= 0.9 else []
        if websocket and "Upgrade" not in hints:
            hints.append("Upgrade")
        if ep.startswith(("http://", "https://", "ws://", "wss://")) and call_conf < 0.9:
            call_conf = 0.65
        raw.append(Endpoint(endpoint=ep, method=method, query_params=sorted(set(qparams)),
                             body_params=sorted(set(bparams)), auth_hints=hints, websocket=websocket,
                             source=source_name, line=line, column=col, confidence=call_conf))

    # Attach GraphQL operations to a nearby /graphql endpoint when present.
    gql_eps = [e.endpoint for e in raw if "graphql" in urlsplit(e.endpoint).path.lower() or e.endpoint.lower().endswith("/gql")]
    for gql, text, line, col, near in graphql_items:
        ep = gql_eps[0] if gql_eps else "graphql"
        if not gql_eps:
            m = re.search(r"(['\"])((?:https?://[^'\"]+|/[^'\"]*?(?:graphql|gql)))\1", near)
            if m:
                norm, _ = _normalize_endpoint_text(m.group(2))
                if norm:
                    ep = norm
        name = gql["name"] or "anonymous"
        raw.append(Endpoint(endpoint=ep, method="POST", graphql_operation=name,
                             graphql_type=gql["type"], graphql_variables=gql["variables"],
                             source=source_name, line=line, column=col, confidence=0.9))
    return _merge_endpoints(raw)


def extract_json_endpoints(obj: Any, source_name: str) -> List[Endpoint]:
    raw: List[Endpoint] = []
    budget = [100000]

    def walk(node: Any, path: str, depth: int, parent_method: str = "", parent_url_key: bool = False) -> None:
        if depth > 60 or budget[0] <= 0:
            return
        budget[0] -= 1
        if isinstance(node, list):
            for item in node:
                walk(item, path + "[]", depth + 1)
        elif isinstance(node, dict):
            method = ""
            for k in ("method", "httpMethod", "verb"):
                v = node.get(k)
                if isinstance(v, str) and v.upper() in _HTTP_METHODS:
                    method = v.upper()
                    break
            headers = node.get("headers")
            hints: List[str] = []
            if isinstance(headers, dict):
                for k in headers.keys():
                    if _AUTH_HEADER_RE.search(str(k) + ":"):
                        hints.append(str(k))
            qkeys: List[str] = []
            if isinstance(node.get("params"), dict):
                qkeys = [str(k) for k in list(node["params"].keys())[:30]]
            bkeys: List[str] = []
            for bk in ("data", "body", "payload"):
                if isinstance(node.get(bk), dict):
                    bkeys.extend(str(k) for k in list(node[bk].keys())[:30])
            for k, v in node.items():
                if budget[0] <= 0:
                    return
                budget[0] -= 1
                if isinstance(v, str):
                    allow_bare = bool(_URL_KEY_RE.search(str(k)))
                    ep, lookup = _normalize_endpoint_text(v, allow_bare_relative=allow_bare)
                    if ep:
                        m = method
                        if not m and re.search(r"^(get|fetch|load|list|create|update|delete)", str(k), re.I):
                            pass
                        qparams = _query_params(lookup)
                        for q in qkeys:
                            if q not in qparams:
                                qparams.append(q)
                        raw.append(Endpoint(endpoint=ep, method=m, query_params=sorted(set(qparams)),
                                             body_params=sorted(set(bkeys)), auth_hints=list(hints),
                                             websocket=ep.startswith(("ws://", "wss://")),
                                             source=source_name, line=1, column=1,
                                             confidence=0.8 if allow_bare or m else 0.62))
                    gql = _graphql_info(v)
                    if gql:
                        gql_ep = "graphql"
                        for cand in node.values():
                            if isinstance(cand, str) and "graphql" in cand.lower():
                                ge, _ = _normalize_endpoint_text(cand)
                                if ge:
                                    gql_ep = ge
                                    break
                        raw.append(Endpoint(endpoint=gql_ep, method="POST",
                                             graphql_operation=gql["name"] or "anonymous",
                                             graphql_type=gql["type"], graphql_variables=gql["variables"],
                                             source=source_name, line=1, column=1, confidence=0.85))
                elif isinstance(v, (dict, list)):
                    walk(v, path + "." + str(k), depth + 1, method, parent_url_key)

    walk(obj, "$", 0)
    return _merge_endpoints(raw)


def referenced_hosts_from_texts(texts: List[str]) -> List[str]:
    found: List[str] = []
    pat = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9._\-\[\]:]+)", re.I)
    for text in texts:
        for m in pat.finditer(text or ""):
            host = m.group(1).lower().strip(".")
            if "@" in host:
                host = host.rsplit("@", 1)[-1]
            # Drop a port if present, keeping bracketed IPv6 intact.
            if host.startswith("["):
                end = host.find("]")
                host = host[:end + 1] if end != -1 else host
            elif host.count(":") == 1:
                host = host.split(":", 1)[0]
            if host and host not in found:
                found.append(host)
    return sorted(found)
