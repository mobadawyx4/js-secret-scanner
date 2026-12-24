"""String value helpers: entropy, bounded decoding, printable checks."""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from typing import List, Tuple

_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")
_PRINTABLE_RE = re.compile(r"^[\x09\x0a\x0d\x20-\x7e]+$")
MAX_DECODED = 200_000


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_printable_text(value: str, threshold: float = 0.92) -> bool:
    if not value:
        return False
    good = sum(1 for c in value if c in "\t\n\r" or 0x20 <= ord(c) <= 0x7E)
    return good / len(value) >= threshold


def decode_base64_blob(value: str) -> List[Tuple[str, str]]:
    """Return at most two decoded printable strings (standard / url-safe)."""
    if len(value) < 16 or len(value) > 1_000_000 or not _B64_RE.match(value):
        return []
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    out: List[Tuple[str, str]] = []
    seen_texts = set()
    for label, alt in (("base64", b"+/"), ("base64url", b"-_")):
        try:
            raw = base64.b64decode(padded.encode("ascii"), altchars=alt, validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError):
            continue
        if len(raw) > MAX_DECODED:
            raw = raw[:MAX_DECODED]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(text) >= 8 and is_printable_text(text, 0.9) and text != value and text not in seen_texts:
            seen_texts.add(text)
            out.append((text, label))
        if len(out) >= 2:
            break
    return out


def decode_hex_blob(value: str) -> List[Tuple[str, str]]:
    if len(value) < 16 or len(value) > 1_000_000 or not _HEX_RE.match(value):
        return []
    core = value[2:] if value.lower().startswith("0x") else value
    if len(core) % 2:
        return []
    try:
        raw = bytes.fromhex(core)
    except ValueError:
        return []
    if len(raw) > MAX_DECODED:
        raw = raw[:MAX_DECODED]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []
    if len(text) >= 8 and is_printable_text(text, 0.9) and text != value:
        return [(text, "hex")]
    return []


PLACEHOLDER_WORDS = (
    "example", "changeme", "placeholder", "your_", "your-", "dummy",
    "redacted", "insert_", "replace_me", "xxxxxx", "0000000000",
)


def looks_placeholder(value: str) -> bool:
    low = value.lower()
    return any(w in low for w in PLACEHOLDER_WORDS)
