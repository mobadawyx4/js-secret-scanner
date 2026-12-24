"""Context-aware classification of candidate values into three buckets."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Optional

from ..core.values import looks_placeholder, shannon_entropy
from . import rules as R


@dataclass
class Draft:
    type: str
    classification: str
    severity: str
    confidence: float
    rationale: str
    custom: bool = False


_KEY_TAIL_RE = re.compile(r"""["']?([A-Za-z_$][\w$.-]{0,80})["']?\s*[:=]\s*$""")
_OAUTH_GENERIC_VALUE = re.compile(r"^[A-Za-z0-9._-]{16,80}$")
_AWS_SECRET_VALUE = re.compile(r"^[A-Za-z0-9/+=]{40}$")
_HEX_FULL = re.compile(r"^[0-9a-fA-F]+$")
_TOKENISH = re.compile(r"^[A-Za-z0-9+/=_.:@~-]+$")
_URLISH = re.compile(r"^(?:https?|wss?|/|\.\.?/)", re.I)


def _key_tail(context: str) -> str:
    prefix = (context or "").split("[VALUE]", 1)[0]
    m = _KEY_TAIL_RE.search(prefix[-160:])
    return m.group(1) if m else ""


def _make(rule: R.Rule) -> Draft:
    return Draft(rule.type, rule.classification, rule.severity, rule.confidence, rule.rationale)


def _draft(t: str, c: str, s: str, conf: float, why: str, custom: bool = False) -> Draft:
    return Draft(t, c, s, conf, why, custom)


def classify_candidate(value: str, context: str = "", key_path: str = "",
                       custom_rules: Optional[List[R.CustomRule]] = None,
                       derived: bool = False) -> Optional[Draft]:
    if not isinstance(value, str) or not value:
        return None
    value = value.strip()
    if len(value) < 3:
        return None
    low = value.lower()
    ctx = context or ""
    ctx_low = ctx.lower()
    key_tail = _key_tail(ctx)
    full_key = (key_path + " " + key_tail).lower()
    placeholder = looks_placeholder(value)

    if not placeholder:
        # 1) Known public-by-design credentials and identifiers (context-gated).
        if R.FIREBASE_KEY.search(value):
            if R.FIREBASE_CONTEXT.search(full_key) or R.FIREBASE_CONTEXT.search(ctx_low):
                return _draft("firebase_api_key", "intended_public", "info", 0.95,
                              "Firebase Web API key in Firebase config context; intended to ship in client apps. Security depends on Firebase rules.")
            return _draft("google_api_key_review", "review", "low", 0.55,
                          "Google API key outside a clear Firebase config; review API restrictions before treating it as sensitive.")

        if R.STRIPE_PUBLIC.search(value):
            return _draft("stripe_publishable_key", "intended_public", "info", 0.96,
                          "Stripe publishable key; designed to be embedded in client-side code.")
        if R.SENTRY_DSN.search(value):
            return _draft("sentry_dsn", "intended_public", "info", 0.9,
                          "Sentry DSN is a client-side ingestion identifier intended to be public.")
        if R.OAUTH_CLIENT_ID.search(value):
            return _draft("public_oauth_client_id", "intended_public", "info", 0.9,
                          "OAuth client ID is a public application identifier, not a client secret.")
        if R.ANALYTICS_ID.search(value) and (R.ANALYTICS_ID.fullmatch(value) or R.HIGH_ENTROPY_KEY.search(ctx_low) is None):
            return _draft("analytics_id", "intended_public", "info", 0.88,
                          "Analytics/tag-manager identifier is routinely embedded in public pages.")
        if R.OAUTH_CONTEXT.search(full_key) and \
                _OAUTH_GENERIC_VALUE.match(value) and not low.startswith(("sk_", "rk_", "whsec_", "akia", "aiza", "bearer")):
            return _draft("public_oauth_client_id", "intended_public", "info", 0.72,
                          "OAuth client ID context holds a non-secret public identifier.")

        # 2) Specific likely-secret shapes.
        for name in ("private_key", "service_account_json", "db_connection_string", "basic_auth_url",
                     "webhook_signing_secret", "bearer_token", "stripe_secret_key", "aws_access_key_id"):
            rule = R._SECRET_SPECIFIC[name]
            if rule.search(value):
                return _make(rule)

        if _AWS_SECRET_VALUE.match(value) and ("aws" in ctx_low or "aws" in full_key) and \
                re.search(r"secret|access", ctx_low + " " + full_key):
            return _draft("aws_secret_access_key", "likely_secret", "critical", 0.9,
                          "40-character AWS-style secret value adjacent to AWS access-key context.")

        if R.JWT.search(value):
            if re.search(r"token|auth|bearer|session|jwt|authorization|credential", ctx_low + " " + full_key):
                return _draft("jwt_token", "likely_secret", "high", 0.86,
                              "JWT literal in an authentication/token context; may grant session or API access.")
            return _draft("embedded_jwt", "review", "low", 0.45,
                          "JWT-shaped literal outside an obvious auth context; verify whether it is a live token.")

        if re.search(r"jwt.{0,20}(secret|key)|signing.{0,20}(secret|key)|(?:secret|key).{0,20}jwt|token.{0,15}secret", full_key) \
                and len(value) >= 12 and not any(c.isspace() for c in value) and shannon_entropy(value) >= 3.0:
            return _draft("jwt_signing_secret", "likely_secret", "high", 0.84,
                          "Non-placeholder literal assigned to a JWT/token signing-secret key.")

        # 3) Review signals that should win over generic credential heuristics.
        m = R.INTERNAL_HOST.search(value)
        if m:
            return _draft("internal_hostname", "review", "low", 0.6,
                          "Internal/staging-looking hostname; review whether it should be exposed in client code.")

        flag_ctx = R.FLAG_CONTEXT.search(full_key) or (not key_tail and R.FLAG_CONTEXT.search(ctx_low[-120:]))
        if R.FEATURE_FLAG_VALUE.match(value) or (
            flag_ctx
            and (low in ("true", "false", "on", "off", "enabled", "disabled", "1", "0", "yes", "no")
                 or re.match(r"^[a-z0-9_-]{3,40}$", low))
        ):
            return _draft("feature_flag", "review", "low", 0.58,
                          "Feature-flag name/value; change-tracking signal rather than a credential.")

        role_ctx = R.ROLE_CONTEXT.search(full_key) or (not key_tail and R.ROLE_CONTEXT.search(ctx_low[-140:]))
        role_shaped = value.startswith(("ROLE_", "PERM_", "SCOPE_")) or ":" in value
        if (role_ctx or role_shaped) and R.ROLE_PERM_VALUE.match(value) and len(value) <= 60:
            return _draft("role_permission", "review", "low", 0.52,
                          "Role/permission/scope identifier; review for privilege hints exposed in client code.")

        if _URLISH.match(value) and (R.DEBUG_ENDPOINT.search(value) or
                                     (R.DEBUG_CONTEXT.search(full_key) and R.DEBUG_ENDPOINT.search(value))):
            return _draft("debug_endpoint", "review", "low", 0.52,
                          "Debug/internal-looking path or endpoint worth reviewing for exposure.")

        if R.STRIPE_TEST_SECRET.search(value):
            rule = next(r for r in R.REVIEW_RULES if r.type == "stripe_test_secret")
            return _make(rule)

        # 4) Generic credential assignment (credential-like key with a real-looking literal).
        sensitive_key = R.SENSITIVE_KEY.search(full_key[-80:]) or (
            not key_tail and R.SENSITIVE_KEY.search(ctx_low[-140:])
        )
        is_hex = bool(_HEX_FULL.match(value))
        ent = shannon_entropy(value)
        if sensitive_key and 8 <= len(value) <= 500 and not any(c.isspace() for c in value) and \
                not R.UUID_RE.match(value) and not _URLISH.match(value) and _TOKENISH.match(value):
            key_low = (full_key + " " + ctx_low[-100:]).lower()
            min_ent = 2.2 if re.search(r"password|passwd|pwd", key_low) else (3.3 if is_hex else 3.1)
            min_len = 8 if re.search(r"password|passwd|pwd", key_low) else 12
            if len(value) >= min_len and ent >= min_ent and not re.match(r"^(?:true|false|null|undefined|none|default)$", low):
                conf = 0.8 if ent >= 4.0 else 0.72
                return _draft("hardcoded_credential", "likely_secret", "high", conf,
                              "Non-placeholder literal assigned to a credential-like key in surrounding context.")

        # 5) High-entropy strings near sensitive names.
        if 20 <= len(value) <= 300 and not any(c.isspace() for c in value) and \
                not R.UUID_RE.match(value) and not _URLISH.match(value) and _TOKENISH.match(value) and \
                R.HIGH_ENTROPY_KEY.search(full_key):
            thresh = 3.4 if is_hex else 4.2
            if ent >= thresh:
                return _draft("high_entropy_value", "review", "medium", 0.66,
                              "High-entropy token-like string near sensitive naming; manual review recommended.")

    # 6) User-supplied regex rules (already validated and compiled as data patterns).
    for rule in custom_rules or []:
        try:
            if rule.pattern.search(value):
                return _draft(rule.type, rule.classification, rule.severity, rule.confidence,
                              rule.rationale, custom=True)
        except Exception:
            continue
    return None
