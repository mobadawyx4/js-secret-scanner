"""HTML asset discovery using html.parser from the standard library."""
from __future__ import annotations

from html.parser import HTMLParser
from typing import Any, Dict, List


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base_href = ""
        self.scripts: List[Dict[str, Any]] = []
        self.links: List[Dict[str, str]] = []
        self.anchors: List[str] = []
        self.assets: List[str] = []
        self._in_script = False
        self._attrs: Dict[str, str] = {}
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs):
        tag = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href") and not self.base_href:
            self.base_href = a["href"].strip()
        elif tag == "script":
            self._in_script = True
            self._attrs = a
            self._buf = []
        elif tag == "link":
            self.links.append(a)
        elif tag in ("a", "area") and a.get("href"):
            self.anchors.append(a["href"].strip())
        elif tag == "iframe" and a.get("src"):
            self.anchors.append(a["src"].strip())
        elif tag in ("img", "source", "video", "audio", "embed") and a.get("src"):
            self.assets.append(a["src"].strip())

    def handle_startendtag(self, tag: str, attrs):
        tag = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link":
            self.links.append(a)
        elif tag == "base" and a.get("href") and not self.base_href:
            self.base_href = a["href"].strip()
        elif tag in ("img", "source", "video", "audio", "embed") and a.get("src"):
            self.assets.append(a["src"].strip())

    def handle_data(self, data: str):
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag: str):
        if tag.lower() == "script" and self._in_script:
            self.scripts.append({"attrs": dict(self._attrs), "content": "".join(self._buf)})
            self._in_script = False
            self._attrs = {}
            self._buf = []


def parse_html(text: str) -> Dict[str, Any]:
    parser = _Collector()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    return {
        "base_href": parser.base_href,
        "scripts": parser.scripts,
        "links": parser.links,
        "anchors": parser.anchors,
        "assets": parser.assets,
    }


def classify_links(links: List[Dict[str, str]]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {"scripts": [], "manifests": [], "jsons": [], "preloads": []}
    for a in links:
        rel = (a.get("rel") or "").lower().split()
        href = (a.get("href") or "").strip()
        if not href:
            continue
        as_ = (a.get("as") or "").lower()
        if "manifest" in rel:
            out["manifests"].append(href)
        elif "modulepreload" in rel and (not as_ or as_ == "script"):
            out["scripts"].append(href)
        elif "preload" in rel and as_ in ("script", "worker", "sharedworker"):
            out["scripts"].append(href)
        elif "preload" in rel and as_ == "fetch" and ".json" in href.split("?", 1)[0].lower():
            out["jsons"].append(href)
    return out
