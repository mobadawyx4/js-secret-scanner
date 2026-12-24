"""Scope-gated stdlib HTTP client: rate limit, retries, redirects, gzip/deflate."""
from __future__ import annotations

import gzip
import io
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set
from urllib.parse import urljoin

from ..core.urlutil import origin_of, resolve_url
from .scope import Scope

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
RETRY_STATUSES = {429, 500, 502, 503, 504}
FORBIDDEN_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection", "upgrade",
    "accept-encoding", "te", "trailer", "proxy-connection",
}


class FetchError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class ScopeRefused(FetchError):
    def __init__(self, url: str, reason: str = "out-of-scope"):
        super().__init__("%s: %s" % (reason, url))
        self.url = url
        self.reason = reason


class TooLarge(FetchError):
    pass


class UnsupportedEncoding(FetchError):
    pass


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    body: bytes
    content_type: str
    encoding: str
    headers: Dict[str, str]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def load_header_file(path: str) -> Dict[str, str]:
    """Parse 'Name: value' lines. Values are never logged or persisted."""
    headers: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if ":" not in line:
                raise ValueError("Header file line %d is not 'Name: value'" % lineno)
            name, value = line.split(":", 1)
            name = name.strip()
            value = value.strip()
            if not name or any(c in name for c in " \t\r\n") or any(ord(c) < 33 or ord(c) > 126 for c in name):
                raise ValueError("Header file line %d has an invalid header name" % lineno)
            if name.lower() in FORBIDDEN_HEADERS:
                raise ValueError("Header %r is not allowed in --header-file" % name)
            if "\r" in value or "\n" in value:
                raise ValueError("Header file line %d contains a newline" % lineno)
            headers[name] = value
    return headers


class HttpClient:
    def __init__(self, scope: Scope, rate: float = 1.0, timeout: float = 20.0,
                 retries: int = 2, max_file_bytes: int = 10 * 1024 * 1024,
                 auth_headers: Optional[Dict[str, str]] = None,
                 auth_origins: Optional[Iterable[str]] = None,
                 max_redirects: int = 5, backoff_base: float = 0.5,
                 sleeper=None, clock=None, user_agent: str = "js-secret-scanner/0.1"):
        self.scope = scope
        self.rate = float(rate)
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.max_file_bytes = int(max_file_bytes)
        self.auth_headers = dict(auth_headers or {})
        self.auth_origins: Set[str] = set(auth_origins or ())
        self.max_redirects = max_redirects
        self.backoff_base = float(backoff_base)
        self._sleep = sleeper or time.sleep
        self._clock = clock or time.monotonic
        self._last_request = None
        self.user_agent = user_agent
        self._opener = urllib.request.build_opener(_NoRedirect())
        self.request_count = 0

    def _rate_wait(self) -> None:
        if self.rate <= 0:
            return
        interval = 1.0 / self.rate
        if self._last_request is not None:
            wait = interval - (self._clock() - self._last_request)
            if wait > 0:
                self._sleep(wait)
        self._last_request = self._clock()

    def _headers_for(self, url: str) -> Dict[str, str]:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if self.auth_headers and origin_of(url) in self.auth_origins:
            for k, v in self.auth_headers.items():
                if k.lower() not in FORBIDDEN_HEADERS:
                    headers[k] = v
        return headers

    def _decode_body(self, data: bytes, encoding: str) -> bytes:
        enc = (encoding or "").strip().lower()
        if enc in ("", "identity"):
            return data
        if enc in ("gzip", "x-gzip"):
            try:
                out = gzip.GzipFile(fileobj=io.BytesIO(data)).read(self.max_file_bytes + 1)
            except (OSError, EOFError, zlib.error) as exc:
                raise FetchError("gzip decode failed") from exc
            if len(out) > self.max_file_bytes:
                raise TooLarge("decompressed body exceeds per-file cap")
            return out
        if enc == "deflate":
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    dec = zlib.decompressobj(wbits)
                    out = dec.decompress(data, self.max_file_bytes + 1)
                    if len(out) > self.max_file_bytes:
                        raise TooLarge("decompressed body exceeds per-file cap")
                    return out
                except zlib.error:
                    continue
            raise FetchError("deflate decode failed")
        if enc == "br":
            raise UnsupportedEncoding("server sent Content-Encoding: br (no stdlib decoder)")
        raise UnsupportedEncoding("unsupported Content-Encoding: %s" % enc[:20])

    def fetch(self, url: str) -> FetchResult:
        current = url
        redirects = 0
        while True:
            if not self.scope.matches(current):
                raise ScopeRefused(current, "redirect out-of-scope" if redirects else "out-of-scope")
            hop = self._fetch_hop(current)
            if hop[0] in REDIRECT_STATUSES:
                status, headers = hop[0], hop[1]
                loc = headers.get("location", "")
                if not loc:
                    raise FetchError("redirect without Location", status=status)
                target = resolve_url(current, loc)
                if not target or not self.scope.matches(target):
                    raise ScopeRefused(target or loc, "redirect out-of-scope")
                redirects += 1
                if redirects > self.max_redirects:
                    raise FetchError("too many redirects")
                current = target
                continue
            status, headers, body = hop
            ctype = headers.get("content-type", "")
            enc_hdr = headers.get("content-encoding", "")
            try:
                body = self._decode_body(body, enc_hdr)
            except FetchError:
                raise
            return FetchResult(url=url, final_url=current, status=status, body=body,
                               content_type=ctype, encoding=enc_hdr, headers=headers)

    def _fetch_hop(self, url: str):
        attempt = 0
        while True:
            self._rate_wait()
            self.request_count += 1
            req = urllib.request.Request(url, headers=self._headers_for(url), method="GET")
            status = None
            headers: Dict[str, str] = {}
            try:
                resp = self._opener.open(req, timeout=self.timeout)
                status = resp.getcode() or 200
                headers = {k.lower(): v for k, v in resp.headers.items()}
                if status in REDIRECT_STATUSES:
                    return status, headers
                if status >= 400:
                    raise FetchError("HTTP %d" % status, status=status)
                try:
                    data = resp.read(self.max_file_bytes + 1)
                finally:
                    resp.close()
                if len(data) > self.max_file_bytes:
                    raise TooLarge("file exceeds per-file cap of %d bytes" % self.max_file_bytes)
                return status, headers, data
            except urllib.error.HTTPError as exc:
                status = exc.code
                headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
                try:
                    exc.read(0)
                except Exception:
                    pass
                try:
                    exc.close()
                except Exception:
                    pass
                if status in REDIRECT_STATUSES:
                    return status, headers
                if status not in RETRY_STATUSES:
                    raise FetchError("HTTP %d" % status, status=status)
                err: Exception = FetchError("HTTP %d" % status, status=status)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                err = FetchError("network error: %s" % type(exc).__name__)
            if attempt >= self.retries:
                raise err
            delay = self.backoff_base * (2 ** attempt)
            retry_after = headers.get("retry-after", "")
            if retry_after.isdigit():
                delay = max(delay, min(float(retry_after), 10.0))
            attempt += 1
            self._sleep(delay)
