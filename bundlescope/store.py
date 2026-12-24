"""Local persistence for UI runs, suppressions, and notes (stdlib only)."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,100}$")


def default_state_dir() -> Path:
    return Path(os.environ.get("BUNDLESCOPE_STATE_DIR", str(Path.home() / ".bundlescope"))).expanduser()


def safe_domain(domain: str) -> str:
    d = re.sub(r"[^a-z0-9.-]+", "_", (domain or "unknown").lower()).strip("._")
    return d or "unknown"


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def suppression_matches(entry: Dict[str, Any], finding: Dict[str, Any]) -> bool:
    fp = entry.get("fingerprint")
    if fp and str(fp).lower() == str(finding.get("fingerprint", "")).lower():
        return True
    rule = entry.get("rule")
    path = entry.get("path")
    if rule and path and rule == finding.get("type"):
        source = str(finding.get("source", ""))
        try:
            url_path = urlsplit(source).path or source
        except ValueError:
            url_path = source
        for candidate in (source, url_path, url_path.lstrip("/")):
            if fnmatch.fnmatchcase(candidate, str(path)) or fnmatch.fnmatchcase(candidate, "*" + str(path).lstrip("*")):
                return True
    return False


def apply_suppressions_to_dicts(findings: List[Dict[str, Any]], suppressions: List[Dict[str, Any]]) -> None:
    for f in findings:
        hit = False
        for s in suppressions:
            if suppression_matches(s, f):
                hit = True
                break
        f["suppressed"] = bool(hit)


class StateStore:
    def __init__(self, state_dir: Optional[Path] = None):
        self.dir = Path(state_dir) if state_dir else default_state_dir()
        self.runs_dir = self.dir / "runs"
        self.sup_dir = self.dir / "suppressions"
        self.notes_dir = self.dir / "notes"

    # ---- runs ----
    def run_dir(self, run_id: str) -> Path:
        if not _RUN_ID_RE.match(run_id or ""):
            raise ValueError("Invalid run id")
        return self.runs_dir / run_id

    def save_run_meta(self, run_id: str, meta: Dict[str, Any]) -> None:
        d = self.run_dir(run_id)
        d.mkdir(parents=True, exist_ok=True)
        write_json_atomic(d / "run_meta.json", meta)

    def load_run_meta(self, run_id: str) -> Optional[Dict[str, Any]]:
        meta = read_json(self.run_dir(run_id) / "run_meta.json")
        return meta if isinstance(meta, dict) else None

    def list_runs(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.runs_dir.is_dir():
            return out
        for d in self.runs_dir.iterdir():
            if not d.is_dir() or not _RUN_ID_RE.match(d.name):
                continue
            meta = read_json(d / "run_meta.json")
            if isinstance(meta, dict) and meta.get("id") == d.name:
                out.append(meta)
        out.sort(key=lambda m: m.get("started_at", ""), reverse=True)
        return out

    def delete_run(self, run_id: str) -> bool:
        d = self.run_dir(run_id)
        if not d.is_dir():
            return False
        shutil.rmtree(d)
        return True

    # ---- suppressions ----
    def load_suppressions(self, domain: str) -> List[Dict[str, Any]]:
        data = read_json(self.sup_dir / (safe_domain(domain) + ".json"), {"suppressions": []})
        items = data.get("suppressions") if isinstance(data, dict) else None
        return [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []

    def save_suppressions(self, domain: str, entries: List[Dict[str, Any]]) -> None:
        write_json_atomic(self.sup_dir / (safe_domain(domain) + ".json"),
                          {"domain": domain, "suppressions": entries})

    def add_suppression(self, domain: str, entry: Dict[str, Any]) -> List[Dict[str, Any]]:
        entries = self.load_suppressions(domain)
        if entry not in entries:
            entries.append(entry)
        self.save_suppressions(domain, entries)
        return entries

    def add_false_positive(self, domain: str, finding: Dict[str, Any], rule_path: bool = False) -> List[Dict[str, Any]]:
        if rule_path:
            entry = {"rule": finding.get("type", ""), "path": finding.get("source", "")}
        else:
            entry = {"fingerprint": finding.get("fingerprint", "")}
            if finding.get("type"):
                entry["rule"] = finding.get("type")
        entries = self.load_suppressions(domain)
        if entry not in entries:
            entries.append(entry)
        self.save_suppressions(domain, entries)
        return entries

    def remove_suppression(self, domain: str, finding: Dict[str, Any]) -> List[Dict[str, Any]]:
        entries = self.load_suppressions(domain)
        kept = [e for e in entries if not suppression_matches(e, finding)]
        self.save_suppressions(domain, kept)
        return kept

    def import_suppressions(self, domain: str, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        current = self.load_suppressions(domain)
        for e in entries:
            if isinstance(e, dict) and e not in current:
                current.append(e)
        self.save_suppressions(domain, current)
        return current

    # ---- notes ----
    def load_notes(self, domain: str) -> Dict[str, str]:
        data = read_json(self.notes_dir / (safe_domain(domain) + ".json"), {})
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
        return {}

    def set_note(self, domain: str, finding_id: str, note: str) -> Dict[str, str]:
        notes = self.load_notes(domain)
        note = (note or "").strip()[:2000]
        if note:
            notes[finding_id] = note
        else:
            notes.pop(finding_id, None)
        write_json_atomic(self.notes_dir / (safe_domain(domain) + ".json"), notes)
        return notes
