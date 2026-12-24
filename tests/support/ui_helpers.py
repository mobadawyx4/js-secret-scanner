"""Loopback UI test client and small timing helpers."""
from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from bundlescope.store import StateStore
from bundlescope.ui_server import make_server


class UIClient:
    def __init__(self, state_dir: Optional[Path] = None, token: str = ""):
        self.tmp = None
        if state_dir is None:
            self.tmp = tempfile.TemporaryDirectory(prefix="bs-ui-state-")
            state_dir = Path(self.tmp.name) / "state"
        self.state = StateStore(Path(state_dir))
        self.server = make_server(port=0, state=self.state, open_browser=False,
                                  token=token or None)
        self.port = self.server.server_address[1]
        self.token = self.server.access_token
        self.csrf = self.server.csrf_token
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        try:
            self.server.shutdown()
        except Exception:
            pass
        try:
            self.server.server_close()
        except Exception:
            pass
        self.thread.join(timeout=2.0)
        if self.tmp is not None:
            self.tmp.cleanup()

    def request(self, method: str, path: str, body: Any = None, *,
                token: Optional[bool] = True, csrf: Optional[bool] = True,
                origin: Optional[bool] = True, headers: Optional[Dict[str, Optional[str]]] = None,
                token_value: Optional[str] = None) -> Tuple[int, Dict[str, str], bytes]:
        h: Dict[str, str] = {}
        if token:
            h["X-BundleScope-Token"] = self.token if token_value is None else token_value
        if method in ("POST", "DELETE"):
            if csrf:
                h["X-CSRF-Token"] = self.csrf
            if origin:
                h["Origin"] = "http://127.0.0.1:%d" % self.port
        data: Optional[bytes] = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/json"
        for k, v in (headers or {}).items():
            # Override/remove default header case-insensitively.
            for existing in list(h):
                if existing.lower() == k.lower():
                    del h[existing]
            if v is not None:
                h[k] = v
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=data, headers=h)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            hs = {k.lower(): v for k, v in resp.getheaders()}
            return status, hs, raw
        finally:
            conn.close()

    def json_request(self, method: str, path: str, body: Any = None, **kwargs):
        status, hs, raw = self.request(method, path, body, **kwargs)
        try:
            obj = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            obj = None
        return status, hs, obj, raw

    def start_scan(self, payload: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
        status, _, obj, raw = self.json_request("POST", "/api/scan", payload)
        if status != 202:
            raise AssertionError("scan start failed: %s %r" % (status, raw[:300]))
        return obj["job_id"], obj["run_id"], obj

    def wait_job(self, job_id: str, timeout: float = 10.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            status, _, obj, raw = self.json_request("GET", "/api/jobs/" + job_id)
            assert status == 200, raw
            last = obj
            if obj["status"] in ("done", "canceled", "failed"):
                return obj
            time.sleep(0.03)
        raise AssertionError("job did not finish: %r" % (last,))

    def run_scan(self, payload: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        job_id, run_id, start = self.start_scan(payload)
        job = self.wait_job(job_id)
        status, _, view, raw = self.json_request("GET", "/api/runs/" + run_id)
        assert status == 200, raw
        return job, view


def fixture_scan_payload(port: int, **overrides) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "target": "http://127.0.0.1:%d/" % port,
        "preset": "deep", "depth": 2, "max_files": 100, "max_pages": 20,
        "rate": 1000, "timeout": 5, "retries": 0,
    }
    payload.update(overrides)
    return payload
