"""Masking and redaction helpers. Raw values must not reach logs by default."""
from __future__ import annotations

import re
from typing import Iterable, List

from .models import sha256_hex

_GENERIC_SECRET_PATTERNS = [
    re.compile(r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}"),
    re.compile(r"whsec_[A-Za-z0-9]{8,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{12,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
]


def mask_value(value: str) -> str:
    if not value:
        return ""
    n = len(value)
    if n <= 8:
        return "…" * min(4, n)
    if n <= 16:
        return value[:2] + "…" + value[-2:]
    return value[:4] + "…" + value[-4:]


def fingerprint(value: str) -> str:
    return sha256_hex(value)


def scrub_generic(text: str) -> str:
    out = text or ""
    for pat in _GENERIC_SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def redact_context(context: str, raw_values: Iterable[str] = ()) -> str:
    """Scrub a context window: known candidate values plus generic secret shapes."""
    out = context or ""
    vals: List[str] = sorted({v for v in raw_values if v and len(v) >= 3}, key=len, reverse=True)
    for val in vals:
        if val in out:
            out = out.replace(val, "[REDACTED]")
    return scrub_generic(out)


def safe_error(exc: BaseException, secrets: Iterable[str] = ()) -> str:
    msg = "%s: %s" % (type(exc).__name__, str(exc))
    for s in secrets:
        if s:
            msg = msg.replace(s, "[REDACTED]")
    return scrub_generic(msg)
