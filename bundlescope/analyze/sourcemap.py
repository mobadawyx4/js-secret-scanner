"""Source Map v3 parsing and generated->original position lookup."""
from __future__ import annotations

import bisect
import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_MAP = {c: i for i, c in enumerate(_B64)}


def _decode_vlq(segment: str) -> List[int]:
    values: List[int] = []
    shift = 0
    value = 0
    for ch in segment:
        digit = _B64_MAP.get(ch)
        if digit is None:
            raise ValueError("invalid base64 VLQ character")
        cont = digit & 32
        digit &= 31
        value += digit << shift
        if cont:
            shift += 5
        else:
            neg = value & 1
            value >>= 1
            values.append(-value if neg else value)
            value = 0
            shift = 0
    if shift:
        raise ValueError("truncated VLQ value")
    return values


class SourceMap:
    def __init__(self, data: Any, url: str = ""):
        self.url = url
        self.valid = False
        self.sources: List[str] = []
        self.sources_content: List[Optional[str]] = []
        self._lines: List[List[Tuple[int, int, int, int]]] = []  # (gen_col, src, orig_line, orig_col) 0-based
        self._cols: List[List[int]] = []
        self.source_root = ""
        if not isinstance(data, dict):
            return
        if int(data.get("version", 3) or 3) != 3:
            return
        root = data.get("sourceRoot") or ""
        self.source_root = str(root)
        raw_sources = data.get("sources")
        if not isinstance(raw_sources, list):
            return
        self.sources = []
        for s in raw_sources:
            s = "" if s is None else str(s)
            if root and s and not s.startswith(("http://", "https://", "/")):
                s = str(root).rstrip("/") + "/" + s.lstrip("/")
            self.sources.append(s)
        contents = data.get("sourcesContent")
        if isinstance(contents, list):
            self.sources_content = [c if isinstance(c, str) else None for c in contents]
        else:
            self.sources_content = [None] * len(self.sources)
        while len(self.sources_content) < len(self.sources):
            self.sources_content.append(None)
        mappings = data.get("mappings")
        if not isinstance(mappings, str):
            self.valid = True
            return
        try:
            self._parse_mappings(mappings)
            self.valid = True
        except (ValueError, IndexError):
            self.valid = False

    def _parse_mappings(self, mappings: str) -> None:
        prev_src = 0
        prev_oline = 0
        prev_ocol = 0
        prev_name = 0
        self._lines = []
        self._cols = []
        for gen_line in mappings.split(";"):
            gen_col = 0
            segs: List[Tuple[int, int, int, int]] = []
            for seg in gen_line.split(","):
                if not seg:
                    continue
                vals = _decode_vlq(seg)
                if not vals:
                    continue
                gen_col += vals[0]
                if len(vals) >= 4:
                    prev_src += vals[1]
                    prev_oline += vals[2]
                    prev_ocol += vals[3]
                    if len(vals) >= 5:
                        prev_name += vals[4]
                    segs.append((gen_col, prev_src, prev_oline, prev_ocol))
            segs.sort(key=lambda s: s[0])
            self._lines.append(segs)
            self._cols.append([s[0] for s in segs])

    def has_content(self, source_index: int) -> bool:
        return 0 <= source_index < len(self.sources_content) and self.sources_content[source_index] is not None

    def lookup(self, line: int, column: int) -> Optional[Dict[str, Any]]:
        """Map 1-based generated line/column to original source and 1-based position."""
        if not self._lines or line < 1 or line > len(self._lines):
            return None
        segs = self._lines[line - 1]
        if not segs:
            return None
        cols = self._cols[line - 1]
        idx = bisect.bisect_right(cols, max(0, column - 1)) - 1
        if idx < 0:
            return None
        gen_col, src, oline, ocol = segs[idx]
        source = self.sources[src] if 0 <= src < len(self.sources) else ""
        return {
            "source": source,
            "source_index": src,
            "line": oline + 1,
            "column": ocol + 1,
            "has_content": self.has_content(src),
        }

    def embedded_sources(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        for i, content in enumerate(self.sources_content):
            if content is not None:
                name = self.sources[i] if i < len(self.sources) else "source-%d" % i
                out.append((name, content))
        return out


def parse_source_map(text: str, map_url: str = "") -> Optional[SourceMap]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    sm = SourceMap(data, map_url)
    return sm if sm.valid else None


def map_url_for_js(js_url: str, sm: SourceMap) -> str:
    return sm.url or js_url + ".map"


def source_display_path(source: str, base_url: str = "") -> str:
    """Webpack-style source paths are normalized for readable reports."""
    s = source or ""
    if s.startswith("webpack://"):
        s = s[len("webpack://"):]
        if s.startswith("."):
            s = s[1:]
        s = s.lstrip("/")
    elif s.startswith("http://") or s.startswith("https://"):
        p = urlsplit(s)
        s = p.path.lstrip("/") or s
    s = s.lstrip("./")
    return s or "(inline source)"
