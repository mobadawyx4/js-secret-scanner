"""Content-addressed snapshot store and manifest."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models import Asset, sha256_hex, utc_now


class Snapshot:
    def __init__(self, out_dir: Path, run_meta: Optional[Dict[str, Any]] = None):
        self.out_dir = Path(out_dir)
        self.dir = self.out_dir / "snapshot"
        self.blobs = self.dir / "blobs"
        self.manifest_path = self.dir / "manifest.json"
        self.assets: List[Asset] = []
        self.out_of_scope: List[Dict[str, str]] = []
        self.run_meta: Dict[str, Any] = dict(run_meta or {})
        self.scope: Dict[str, Any] = {}
        self.stats: Dict[str, Any] = {}
        self.resumed = False
        if self.manifest_path.exists():
            self._load()
        else:
            self.dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.dir, 0o700)
            self.blobs.mkdir(parents=True, exist_ok=True)
            os.chmod(self.blobs, 0o700)

    def _load(self) -> None:
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        self.resumed = True
        self.assets = [Asset.from_dict(a) for a in data.get("assets", []) if isinstance(a, dict)]
        self.out_of_scope = list(data.get("out_of_scope", []))
        merged = dict(data.get("run", {}))
        merged.update(self.run_meta)
        self.run_meta = merged
        self.scope = dict(data.get("scope", {}))
        self.stats = dict(data.get("stats", {}))

    def asset_by_url(self, url: str) -> Optional[Asset]:
        for a in self.assets:
            if a.url == url:
                return a
        return None

    def has_url(self, url: str) -> bool:
        return any(a.url == url for a in self.assets)

    def write_blob(self, data: bytes) -> str:
        digest = sha256_hex(data)
        path = self.blobs / digest
        if not path.exists():
            self.blobs.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".blob-", dir=str(self.blobs))
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        return digest

    def read_blob(self, digest: str) -> bytes:
        return (self.blobs / digest).read_bytes()

    def blob_exists(self, digest: str) -> bool:
        return bool(digest) and (self.blobs / digest).is_file()

    def add_asset(self, asset: Asset) -> None:
        existing = self.asset_by_url(asset.url)
        if existing is not None:
            self.assets[self.assets.index(existing)] = asset
        else:
            self.assets.append(asset)

    def add_out_of_scope(self, url: str, referenced_from: str, kind: str) -> None:
        key = (url, referenced_from, kind)
        for item in self.out_of_scope:
            if (item.get("url"), item.get("referenced_from"), item.get("kind")) == key:
                return
        self.out_of_scope.append({"url": url, "referenced_from": referenced_from, "kind": kind})

    def total_blob_bytes(self) -> int:
        seen = set()
        total = 0
        for a in self.assets:
            if a.sha256 and a.sha256 not in seen and self.blob_exists(a.sha256):
                seen.add(a.sha256)
                total += a.size
        return total

    def save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        data = {
            "schema_version": 1,
            "saved_at": utc_now(),
            "run": self.run_meta,
            "scope": self.scope,
            "stats": self.stats,
            "assets": [a.to_dict() for a in self.assets],
            "out_of_scope": self.out_of_scope,
        }
        fd, tmp = tempfile.mkstemp(prefix=".manifest-", dir=str(self.dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.manifest_path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def load_snapshot_manifest(path: Path) -> Dict[str, Any]:
    p = Path(path)
    if p.is_dir():
        candidates = [p / "snapshot" / "manifest.json", p / "manifest.json"]
        for c in candidates:
            if c.is_file():
                return json.loads(c.read_text(encoding="utf-8"))
    raise FileNotFoundError("No snapshot manifest found at %s" % path)
