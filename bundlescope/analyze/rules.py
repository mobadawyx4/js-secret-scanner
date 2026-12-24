"""Rule definitions and custom-rule validation. No code execution."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

CLASSIFICATIONS = ("likely_secret", "review", "intended_public")
SEVERITIES = ("critical", "high", "medium", "low", "info")
_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class Rule:
    type: str
    pattern: Any  # compiled regex or None
    classification: str
    severity: str
    confidence: float
    rationale: str
    custom: bool = False
    flags: int = 0

    def search(self, value: str):
        if self.pattern is None:
            return None
        return self.pattern.search(value)


@dataclass(frozen=True)
class CustomRule:
    type: str
    pattern: Any
    classification: str
    severity: str
    confidence: float
    rationale: str


def _c(pattern: str, flags: int = 0):
    return re.compile(pattern, flags)


# Patterns used by the classifier. Context gating lives in classify.py.
STRIPE_SECRET = _c(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,}\b")
STRIPE_TEST_SECRET = _c(r"\bsk_test_[0-9A-Za-z]{10,}\b")
AWS_ACCESS_KEY = _c(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b")
PRIVATE_KEY = _c(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
SERVICE_ACCOUNT = _c(r'"type"\s*:\s*"service_account"[\s\S]*"private_key"|"private_key"[\s\S]*"type"\s*:\s*"service_account"')
DB_URI = _c(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|oracle|jdbc:[a-z0-9]+)://[^/\s:@]+:[^@\s/]+@[^\s/]+")
BASIC_AUTH_URL = _c(r"\bhttps?://[^/\s:@]+:[^@\s/]+@[^\s/]+")
WEBHOOK_SECRET = _c(r"\bwhsec_[A-Za-z0-9]{16,}\b")
BEARER = _c(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I)
JWT = _c(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")
FIREBASE_KEY = _c(r"AIza[0-9A-Za-z_-]{35}")
STRIPE_PUBLIC = _c(r"\bpk_(?:live|test)_[0-9A-Za-z]{10,}\b")
SENTRY_DSN = _c(r"https://[0-9a-fA-F]{16,}@o[0-9]+\.ingest(?:\.[a-z0-9-]+)?\.sentry\.io/[0-9]+|https://[0-9a-fA-F]{16,}@sentry\.io/[0-9]+")
ANALYTICS_ID = _c(r"\b(?:G-[A-Z0-9]{6,16}|UA-[0-9]{4,12}-[0-9]{1,4}|GTM-[A-Z0-9]{4,12}|AW-[0-9]{6,12})\b")
OAUTH_CLIENT_ID = _c(r"\b[0-9]{6,}-[a-z0-9]{16,}\.apps\.googleusercontent\.com\b|\b[A-Za-z0-9_-]{16,}\.apps\.googleusercontent\.com\b")
INTERNAL_HOST = _c(
    r"\b(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|corp|intranet|local|lan)|"
    r"(?:[a-z0-9-]+\.)*(?:internal|corp|intranet|staging|stage|preprod|uat|qa|dev|test)\.(?:[a-z0-9-]+\.)*[a-z]{2,24})"
    r"(?::[0-9]{2,5})?\b",
    re.I,
)
FEATURE_FLAG_VALUE = _c(r"^(?:FEATURE|FLAG|FF|TOGGLE)_[A-Z0-9_]{3,80}$")
ROLE_PERM_VALUE = _c(r"^(?:ROLE_|PERM_|SCOPE_)?[A-Z][A-Z0-9_:-]{2,60}$|^[a-z][a-z0-9_-]{1,30}:[a-z0-9_*:-]{1,40}$")
DEBUG_ENDPOINT = _c(r"(?:^|/)(?:__debug|_debug|debug|actuator|test-only|staging|internal)(?:/|\?|$)", re.I)
UUID_RE = _c(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SENSITIVE_KEY = _c(
    r"(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret|"
    r"access[_-]?key|auth[_-]?key|credential|signing[_-]?key|webhook)",
    re.I,
)
PUBLIC_KEY_NAME = _c(r"firebase|projectid|authdomain|databaseurl|messagingsenderid|storagebucket|appid|measurementid", re.I)
OAUTH_CONTEXT = _c(r"oauth|client[_-]?id|clientid|openid|authorize", re.I)
FIREBASE_CONTEXT = _c(r"firebase|projectid|authdomain|databaseurl|messagingsenderid|storagebucket|appid|measurementid", re.I)
HIGH_ENTROPY_KEY = _c(
    r"(?:secret|token|key|password|passwd|pwd|auth|credential|session|jwt|signing|private|webhook)",
    re.I,
)
ROLE_CONTEXT = _c(r"role|permission|permissions|scope|scopes|authority|authorities|acl|access[_-]?level", re.I)
FLAG_CONTEXT = _c(r"feature[_-]?flag|feature[_-]?toggle|flags?|toggle|rollout|experiment", re.I)
DEBUG_CONTEXT = _c(r"debug|actuator|test[_-]?only|internal|staging|todo|fixme", re.I)


def _rule(type_: str, pattern, classification: str, severity: str, confidence: float, rationale: str, custom: bool = False) -> Rule:
    return Rule(type_, pattern, classification, severity, confidence, rationale, custom=custom)


PUBLIC_RULES = [
    _rule("firebase_api_key", FIREBASE_KEY, "intended_public", "info", 0.95,
          "Firebase Web API keys are identifiers shipped in client apps; security relies on Firebase rules, not key secrecy."),
    _rule("stripe_publishable_key", STRIPE_PUBLIC, "intended_public", "info", 0.96,
          "Stripe publishable keys are designed to be embedded in client-side code."),
    _rule("sentry_dsn", SENTRY_DSN, "intended_public", "info", 0.9,
          "Sentry DSNs are client-side ingestion identifiers and are intended to be public."),
    _rule("analytics_id", ANALYTICS_ID, "intended_public", "info", 0.9,
          "Analytics/tag-manager identifiers are routinely embedded in public pages."),
    _rule("public_oauth_client_id", OAUTH_CLIENT_ID, "intended_public", "info", 0.9,
          "OAuth client IDs are public application identifiers, not client secrets."),
]

REVIEW_RULES = [
    _rule("google_api_key_review", FIREBASE_KEY, "review", "low", 0.55,
          "Google API key outside a clear Firebase config; review API restrictions before treating it as sensitive."),
    _rule("internal_hostname", INTERNAL_HOST, "review", "low", 0.62,
          "Internal/staging-looking hostname; review whether it should be exposed in public client code."),
    _rule("feature_flag", FEATURE_FLAG_VALUE, "review", "low", 0.6,
          "Feature-flag-like identifier; useful change-tracking signal, not a credential."),
    _rule("debug_endpoint", DEBUG_ENDPOINT, "review", "low", 0.5,
          "Debug/internal-looking path or endpoint worth reviewing for exposure."),
    _rule("stripe_test_secret", STRIPE_TEST_SECRET, "review", "low", 0.6,
          "Stripe test-mode secret key; not a live credential, but still a hardcoded secret-shaped value."),
]

_SECRET_SPECIFIC = {
    "private_key": _rule("private_key", PRIVATE_KEY, "likely_secret", "critical", 0.99,
                         "PEM private key material embedded in client-side content."),
    "service_account_json": _rule("service_account_json", SERVICE_ACCOUNT, "likely_secret", "critical", 0.96,
                                  "Service-account JSON containing private key material."),
    "db_connection_string": _rule("db_connection_string", DB_URI, "likely_secret", "high", 0.95,
                                  "Database connection URI with embedded credentials."),
    "basic_auth_url": _rule("basic_auth_url", BASIC_AUTH_URL, "likely_secret", "high", 0.9,
                            "URL containing embedded user:password credentials."),
    "webhook_signing_secret": _rule("webhook_signing_secret", WEBHOOK_SECRET, "likely_secret", "high", 0.95,
                                    "Webhook signing secret prefix (whsec_) exposes webhook verification."),
    "bearer_token": _rule("bearer_token", BEARER, "likely_secret", "high", 0.9,
                          "Bearer token literal embedded in config or code."),
    "stripe_secret_key": _rule("stripe_secret_key", STRIPE_SECRET, "likely_secret", "critical", 0.98,
                                "Live Stripe secret/restricted key prefix; grants payment API access."),
    "aws_access_key_id": _rule("aws_access_key_id", AWS_ACCESS_KEY, "likely_secret", "high", 0.9,
                               "AWS access key identifier in client content; check for a paired secret and rotate."),
}


def validate_custom_rules(obj: Any) -> Tuple[List[CustomRule], List[str]]:
    errors: List[str] = []
    if not isinstance(obj, dict) or not isinstance(obj.get("rules"), list):
        return [], ["Custom rules JSON must be an object with a 'rules' array"]
    out: List[CustomRule] = []
    if len(obj["rules"]) > 200:
        errors.append("Custom rules capped at 200 entries")
    for i, item in enumerate(obj["rules"][:200]):
        if not isinstance(item, dict):
            errors.append("Rule %d must be an object" % i)
            continue
        rtype = item.get("type")
        pattern = item.get("pattern")
        classification = item.get("classification")
        severity = item.get("severity", "medium")
        confidence = item.get("confidence", 0.7)
        rationale = item.get("rationale", "Custom rule matched.")
        if not isinstance(rtype, str) or not _IDENT_RE.match(rtype):
            errors.append("Rule %d has an invalid type" % i)
            continue
        if not isinstance(pattern, str) or not pattern or len(pattern) > 500:
            errors.append("Rule %d pattern must be a non-empty string of at most 500 characters" % i)
            continue
        if classification not in CLASSIFICATIONS:
            errors.append("Rule %d classification must be one of %s" % (i, ", ".join(CLASSIFICATIONS)))
            continue
        if severity not in SEVERITIES:
            errors.append("Rule %d severity must be one of %s" % (i, ", ".join(SEVERITIES)))
            continue
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not (0 <= confidence <= 1):
            errors.append("Rule %d confidence must be between 0 and 1" % i)
            continue
        if not isinstance(rationale, str) or not rationale.strip():
            errors.append("Rule %d rationale must be a non-empty string" % i)
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            errors.append("Rule %d pattern does not compile: %s" % (i, exc))
            continue
        out.append(CustomRule(type=rtype, pattern=compiled, classification=classification,
                              severity=severity, confidence=float(confidence), rationale=rationale[:500]))
    return out, errors
