"""URL and text helpers."""
from __future__ import annotations

import codecs
import re
from typing import Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

_WS = re.compile(r"\s+")
_META_CHARSET = re.compile(br"<meta[^>]+charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", re.I)


def strip_fragment(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def normalize_url(url: str) -> str:
    p = urlsplit(url.strip())
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    if not scheme or not host:
        return url.strip()
    try:
        host = host.encode("idna").decode("ascii")
    except Exception:
        pass
    port = p.port
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = "[" + host + "]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc += ":%d" % port
    if p.username or p.password:
        userinfo = p.username or ""
        if p.password:
            userinfo += ":" + p.password
        netloc = userinfo + "@" + netloc
    path = p.path or "/"
    return urlunsplit((scheme, netloc, path, p.query, ""))


def origin_of(url: str) -> str:
    p = urlsplit(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return "%s://%s:%s" % (scheme, host, port)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def resolve_url(base: str, ref: str) -> str:
    ref = (ref or "").strip()
    if not ref:
        return ""
    try:
        return strip_fragment(urljoin(base, ref))
    except ValueError:
        return ""


def path_extension(url: str) -> str:
    path = urlsplit(url).path.lower()
    name = path.rsplit("/", 1)[-1]
    if name.startswith(".") and name.count(".") == 1:
        return ""
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[-1]


def decode_text(data: bytes, content_type: str = "", is_html: bool = False) -> Tuple[str, str]:
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig", "replace"), "utf-8-sig"
    if data.startswith(codecs.BOM_UTF16_LE) or data.startswith(codecs.BOM_UTF16_BE):
        return data.decode("utf-16", "replace"), "utf-16"
    enc = ""
    m = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type or "", re.I)
    if m:
        enc = m.group(1)
    if not enc and is_html:
        m2 = _META_CHARSET.search(data[:4096])
        if m2:
            enc = m2.group(1).decode("ascii", "ignore")
    if enc:
        try:
            codecs.lookup(enc)
            return data.decode(enc, "replace"), enc
        except (LookupError, UnicodeError):
            pass
    return data.decode("utf-8", "replace"), "utf-8"


def clean_ws(value: str, limit: int = 240) -> str:
    return _WS.sub(" ", value or "").strip()[:limit]
