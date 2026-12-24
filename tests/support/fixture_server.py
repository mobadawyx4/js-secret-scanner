"""Test helpers: a local fixture site and an out-of-scope trap server."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

try:  # imported as tests.support.fixture_server
    from .synthetic import materialize_text
except ImportError:  # imported directly when tools/ adds tests/support to sys.path
    from synthetic import materialize_text

FIXTURE_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "site"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
    ".map": "application/json; charset=utf-8", ".css": "text/css; charset=utf-8",
}


def _substitute(text: str, out_of_scope_origin: str) -> str:
    return materialize_text(text).replace("{{OUT_OF_SCOPE}}", out_of_scope_origin)


class FixtureSiteServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, fixture_dir: Path, out_of_scope_origin: str):
        self.fixture_dir = Path(fixture_dir)
        self.out_of_scope_origin = out_of_scope_origin
        self.requests: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), FixtureHandler)


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, status: int, body: bytes, content_type: str = "text/plain; charset=utf-8",
              headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.server.lock:
            self.server.requests.append({
                "path": path, "raw": self.path, "host": self.headers.get("Host", ""),
                "authorization": self.headers.get("Authorization", ""),
                "x_api_key": self.headers.get("X-Api-Key", ""),
            })
        oos = self.server.out_of_scope_origin
        if path in ("/redirect-in-scope",):
            self._send(302, b"", "text/plain", {"Location": "/about.html"})
            return
        if path in ("/redirect-out",):
            self._send(302, b"", "text/plain", {"Location": oos + "/redirected-page"})
            return
        if path in ("/redirect-js-out",):
            self._send(302, b"", "text/plain", {"Location": oos + "/redirected.js"})
            return
        if path.startswith("/api/"):
            self._send(200, json.dumps({"ok": True, "path": path}).encode("utf-8"), "application/json")
            return
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (self.server.fixture_dir / rel).resolve()
        try:
            target.relative_to(self.server.fixture_dir.resolve())
        except ValueError:
            self._send(403, b"forbidden")
            return
        if target.is_file():
            raw = target.read_bytes().decode("utf-8", "replace")
            body = _substitute(raw, oos).encode("utf-8")
            self._send(200, body, _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream"))
            return
        if path.startswith("/static/js/") and path.endswith(".js"):
            # Unknown script referenced by the fixture (e.g. redirected-js-out target
            # is never requested because it is out of scope). In-scope missing files 404.
            pass
        self._send(404, b"not found")

    def do_HEAD(self):
        self.do_GET()


class OutOfScopeTrapServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        self.requests: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), _TrapHandler)


class _TrapHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        with self.server.lock:
            self.server.requests.append({"path": self.path, "host": self.headers.get("Host", "")})
        body = b"window.OUT_OF_SCOPE_TRAP = true;"
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_HEAD(self):
        self.do_GET()


def start_server(httpd: ThreadingHTTPServer) -> threading.Thread:
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return t


def stop_server(httpd: ThreadingHTTPServer, thread: Optional[threading.Thread] = None) -> None:
    try:
        httpd.shutdown()
    except Exception:
        pass
    try:
        httpd.server_close()
    except Exception:
        pass
    if thread is not None:
        thread.join(timeout=2.0)


def origin_of_port(port: int, host: str = "127.0.0.1") -> str:
    return "http://%s:%d" % (host, port)
