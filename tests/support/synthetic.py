"""Synthetic values and placeholder materialization for tests, fixtures and corpus.

Partner-shaped and credential-like synthetic values are assembled from fragments at
runtime so the repository itself never contains literal secret-shaped strings.
Static fixtures/corpus files hold clear ``{{TEST_...}}`` placeholders that are
substituted by the fixture HTTP server, the corpus evaluator, or test helpers
immediately before analysis. All values are visibly synthetic test data.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Dict

# Prefixes and headers assembled from fragments (no complete secret-shaped literal).
_STRIPE_LIVE = "sk_" + "live_"
_STRIPE_TEST = "sk_" + "test_"
_STRIPE_PK_LIVE = "pk_" + "live_"
_STRIPE_PK_TEST = "pk_" + "test_"
STRIPE_LIVE_PREFIX = _STRIPE_LIVE
_WHSEC = "wh" + "sec_"
_FIREBASE = "AI" + "za"
_PRIVATE_KEY_BEGIN = "-----BEGIN " + "RSA " + "PRIVATE KEY-----"
_PRIVATE_KEY_END = "-----END " + "RSA " + "PRIVATE KEY-----"


def _s(*parts: str) -> str:
    return "".join(parts)


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _jwt_part(claims: Dict[str, object]) -> str:
    """Assemble one unsigned JWT segment at runtime (never stored literally)."""
    raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _hex_bytes(value: str) -> str:
    return "0x" + value.encode("utf-8").hex()


def _char_codes(value: str) -> str:
    return ",".join(str(ord(ch)) for ch in value)


def _js_hex_escapes(value: str) -> str:
    return "".join("\\x%02x" % b for b in value.encode("utf-8"))


# ---- Firebase / public-by-design identifiers ----
FIREBASE_KEY = _s(_FIREBASE, "SyB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwX")
CORPUS_FIREBASE_KEY = _s(_FIREBASE, "SyCorpusFixtureFirebaseKey12345678901")
OAUTH_CLIENT_ID = _s("123456789012", "-", "abcdefghijklmnopqrstuvwxyz123456", ".",
                     "apps.googleusercontent.com")
CORPUS_OAUTH_CLIENT_ID = _s("123456789012", "-", "corpusclientid", ".",
                            "apps.googleusercontent.com")

# ---- Fixture site values ----
FIXTURE_SK_INLINE = _s(_STRIPE_LIVE, "51InlineHtmlFixtureSecretKey12345")
FIXTURE_PK_INLINE = _s(_STRIPE_PK_TEST, "51PublishableFixtureKey0001")
FIXTURE_SK_CONFIG = _s(_STRIPE_LIVE, "51ConfigJsonSecretKeyAbCdEfGhIjKl")
FIXTURE_PK_CONFIG = _s(_STRIPE_PK_TEST, "51ConfigPublicKeyAbCdEfGhIjKl")
FIXTURE_PK_APP = _s(_STRIPE_PK_LIVE, "51FixturePublishableKeyAbCdEfGh")
FIXTURE_SENTRY_APP = _s("https://", "1234567890abcdef1234567890abcdef", "@", "o123456",
                        ".ingest.sentry.io/7654321")
FIXTURE_ANALYTICS_APP = "G-" + "FIXTURE01"
FIXTURE_BEARER_APP = _s(
    "Bearer ",
    _jwt_part({"alg": "HS256", "typ": "JWT"}), ".",
    _jwt_part({"sub": "1234567890", "name": "Fixture User", "iat": 1700000000}), ".",
    "FixtureSignaturePart1234567890",
)
FIXTURE_SK_APP = _s(_STRIPE_LIVE, "51AppJsFixtureSecretKey123456789")
FIXTURE_DB_URI_APP = _s("postgres://", "fixture_user:", "FixtureDbPassw0rd!", "@",
                        "db.fixture.internal:5432/fixture")
FIXTURE_WHSEC_APP = _s(_WHSEC, "51AppJsWebhookSigningSecret1234567890")
FIXTURE_WHSEC_VENDOR = _s(_WHSEC, "51VendorWebhookSigningSecret1234567890")
FIXTURE_PRIVATE_KEY_JS = _s(
    _PRIVATE_KEY_BEGIN, "\\n",
    "MIIEowIBAAKCAQEAfixtureOnlyNotARealKeyMaterialAbCdEfGhIjKlMnOpQrStUvWxYz123456",
    "\\n", _PRIVATE_KEY_END, "\\n",
)
FIXTURE_SK_VENDOR_MAP = _s(_STRIPE_LIVE, "51VendorSourceMapOnlySecret123456")
FIXTURE_SK_ABOUT = _s(_STRIPE_LIVE, "51AboutPageSecretKeyAbCdEfGhIjKlMn")
FIXTURE_SK_CHUNK = _s(_STRIPE_LIVE, "51ChunkMapSecretKeyAbCdEfGhIj")
FIXTURE_SK_LAZY = _s(_STRIPE_LIVE, "51LazyChunkSecretKeyAbCdEfGhIjKl")
FIXTURE_PK_MODULE = _s(_STRIPE_PK_TEST, "51ModulePreloadPublicKey0002")

# ---- HAR values ----
HAR_SK_BUNDLE = _s(_STRIPE_LIVE, "51HarLoggedInSecretKeyAbCdEfGh")
HAR_WHSEC_BUNDLE = _s(_WHSEC, "51HarWebhookSecretValue1234567890")
HAR_SK_JSON = _s(_STRIPE_LIVE, "51HarJsonSecretKeyAbCdEfGhIjKl")
HAR_SK_OUT_OF_SCOPE = _s(_STRIPE_LIVE, "51ShouldNeverBeAnalyzedFromHar")
HAR_SENTRY_DSN = _s("https://", "1234567890abcdef1234567890abcdef", "@", "o99",
                    ".ingest.sentry.io/42")
HAR_PUBLIC_JS = _s(
    "const firebaseConfig = { apiKey: '", FIREBASE_KEY,
    "', projectId: 'har-fixture' };\n",
    "const sentry = '", HAR_SENTRY_DSN, "';\n",
    "fetch('/api/har/public?page=1');\n",
)
HAR_PUBLIC_JS_B64 = _b64(HAR_PUBLIC_JS)

# ---- Corpus values ----
CORPUS_SK_CONFIG = _s(_STRIPE_LIVE, "51CorpusJsonAssetSecretKeyAbCdEf10")
CORPUS_PK = _s(_STRIPE_PK_TEST, "51CorpusPublishableKeyAbCdEfGhIjKl")
CORPUS_SK_PLAIN = _s(_STRIPE_LIVE, "51CorpusPlainEnvSecretKeyAbCdEf01")
CORPUS_DB_URI = _s("postgres://", "corpus_user:", "CorpusDbPassw0rd!", "@",
                   "db.corpus.internal:5432/corpus")
CORPUS_SENTRY_DSN = _s("https://", "1234567890abcdef1234567890abcdef", "@", "o4242",
                       ".ingest.sentry.io/4242")
CORPUS_ANALYTICS = "G-" + "CORPUS01"
CORPUS_SK_DECOY = _s(_STRIPE_LIVE, "exampleNotARealSecret0000")
CORPUS_SK_TEMPLATE = _s(_STRIPE_LIVE, "51CorpusTemplateLiteralSecretAbCdEf03")
CORPUS_SK_BASE64 = _s(_STRIPE_LIVE, "51CorpusBase64DecodedSecretAbCdEf04")
CORPUS_SK_BASE64_BLOB = _b64(CORPUS_SK_BASE64)
CORPUS_WHSEC_HEX = _s(_WHSEC, "51CorpusHexDecodedSecretAbCdEf05")
CORPUS_WHSEC_HEX_BLOB = _hex_bytes(CORPUS_WHSEC_HEX)
CORPUS_SK_CHARCODE = _s(_STRIPE_LIVE, "51CorpusCharCodeSecretKeyAbCdEf06")
CORPUS_SK_CHARCODE_ARGS = _char_codes(CORPUS_SK_CHARCODE)
CORPUS_SK_ESCAPES = _s(_STRIPE_LIVE, "51CorpusEscapeDecodedSecretAbCdEf07")
CORPUS_SK_ESCAPES_JS = _js_hex_escapes(CORPUS_SK_ESCAPES)
CORPUS_SK_JSON_BLOB = _s(_STRIPE_LIVE, "51CorpusJsonBlobSecretKeyAbCdEf08")
CORPUS_SK_SOURCEMAP = _s(_STRIPE_LIVE, "51CorpusSourceMapOnlySecretAbCdEf09")
CORPUS_CONCAT_WHSEC = _s(_WHSEC, "51CorpusConcatWebhook", "SecretAbCdEf02")

# ---- Values used directly by unit tests ----
ANALYZER_SECRET = _s(_STRIPE_LIVE, "51AnalyzerSecretKeyAbCdEfGhIjKl")
ANALYZER_PUBLIC = _s(_STRIPE_PK_TEST, "51AnalyzerPublicKeyAbCdEfGhIjKl")
ANALYZER_BASE64_SECRET = _s(_STRIPE_LIVE, "51AnalyzerBase64SecretAbCdEfGh")
ANALYZER_BASE64_BLOB = _b64(ANALYZER_BASE64_SECRET)
REPORT_SECRET = _s(_STRIPE_LIVE, "51ReportRedactionSecretKeyAbCdEfGh")
REPORT_PUBLIC = _s(_STRIPE_PK_TEST, "51ReportPublicKeyAbCdEfGhIjKl")
DIFF_REMOVED_SECRET = _s(_STRIPE_LIVE, "51DiffRemovedSecretAbCdEfGh")
DIFF_ADDED_SECRET = _s(_STRIPE_LIVE, "51DiffAddedSecretAbCdEfGhIj")
RESCAN_SECRET = _s(_STRIPE_LIVE, "51RescanSuppressionSecretAbCdEf")
SLOW_SECRET = _s(_STRIPE_LIVE, "51SlowPartialSecretKeyAbCd")
HEADER_AUTH_VALUE = _s("Bearer ", "HeaderFileSecretTokenValue123456789")
HEADER_API_KEY_VALUE = "HeaderFileApiKeyValue987654321"

# Clear placeholders used in static fixtures/corpus. They are substituted before
# analysis; the placeholder names themselves contain no partner-shaped values.
PLACEHOLDER_VALUES: Dict[str, str] = {
    "{{FIREBASE_KEY}}": FIREBASE_KEY,
    "{{TEST_FIXTURE_SK_INLINE}}": FIXTURE_SK_INLINE,
    "{{TEST_FIXTURE_PK_INLINE}}": FIXTURE_PK_INLINE,
    "{{TEST_FIXTURE_SK_CONFIG}}": FIXTURE_SK_CONFIG,
    "{{TEST_FIXTURE_PK_CONFIG}}": FIXTURE_PK_CONFIG,
    "{{TEST_FIXTURE_PK_APP}}": FIXTURE_PK_APP,
    "{{TEST_FIXTURE_SENTRY_APP}}": FIXTURE_SENTRY_APP,
    "{{TEST_FIXTURE_ANALYTICS_APP}}": FIXTURE_ANALYTICS_APP,
    "{{TEST_FIXTURE_BEARER_APP}}": FIXTURE_BEARER_APP,
    "{{TEST_FIXTURE_SK_APP}}": FIXTURE_SK_APP,
    "{{TEST_FIXTURE_DB_URI_APP}}": FIXTURE_DB_URI_APP,
    "{{TEST_FIXTURE_WHSEC_APP}}": FIXTURE_WHSEC_APP,
    "{{TEST_FIXTURE_WHSEC_VENDOR}}": FIXTURE_WHSEC_VENDOR,
    "{{TEST_FIXTURE_PRIVATE_KEY_JS}}": FIXTURE_PRIVATE_KEY_JS,
    "{{TEST_FIXTURE_SK_VENDOR_MAP}}": FIXTURE_SK_VENDOR_MAP,
    "{{TEST_FIXTURE_SK_ABOUT}}": FIXTURE_SK_ABOUT,
    "{{TEST_FIXTURE_SK_CHUNK}}": FIXTURE_SK_CHUNK,
    "{{TEST_FIXTURE_SK_LAZY}}": FIXTURE_SK_LAZY,
    "{{TEST_FIXTURE_PK_MODULE}}": FIXTURE_PK_MODULE,
    "{{TEST_FIXTURE_OAUTH_LAZY}}": OAUTH_CLIENT_ID,
    "{{TEST_HAR_SK_BUNDLE}}": HAR_SK_BUNDLE,
    "{{TEST_HAR_WHSEC_BUNDLE}}": HAR_WHSEC_BUNDLE,
    "{{TEST_HAR_PUBLIC_JS_B64}}": HAR_PUBLIC_JS_B64,
    "{{TEST_HAR_SK_JSON}}": HAR_SK_JSON,
    "{{TEST_HAR_SK_OOS}}": HAR_SK_OUT_OF_SCOPE,
    "{{TEST_CORPUS_SK_CONFIG}}": CORPUS_SK_CONFIG,
    "{{TEST_CORPUS_FIREBASE}}": CORPUS_FIREBASE_KEY,
    "{{TEST_CORPUS_PK}}": CORPUS_PK,
    "{{TEST_CORPUS_SK_PLAIN}}": CORPUS_SK_PLAIN,
    "{{TEST_CORPUS_DB_URI}}": CORPUS_DB_URI,
    "{{TEST_CORPUS_OAUTH}}": CORPUS_OAUTH_CLIENT_ID,
    "{{TEST_CORPUS_SENTRY}}": CORPUS_SENTRY_DSN,
    "{{TEST_CORPUS_ANALYTICS}}": CORPUS_ANALYTICS,
    "{{TEST_CORPUS_SK_DECOY}}": CORPUS_SK_DECOY,
    "{{TEST_CORPUS_SK_TEMPLATE}}": CORPUS_SK_TEMPLATE,
    "{{TEST_CORPUS_SK_SOURCEMAP}}": CORPUS_SK_SOURCEMAP,
    "{{TEST_CORPUS_B64_STRIPE}}": CORPUS_SK_BASE64_BLOB,
    "{{TEST_CORPUS_HEX_WEBHOOK}}": CORPUS_WHSEC_HEX_BLOB,
    "{{TEST_CORPUS_CHARCODE_STRIPE_ARGS}}": CORPUS_SK_CHARCODE_ARGS,
    "{{TEST_CORPUS_ESCAPE_STRIPE}}": CORPUS_SK_ESCAPES_JS,
    "{{TEST_CORPUS_SK_JSON_BLOB}}": CORPUS_SK_JSON_BLOB,
    "{{TEST_CONCAT_WHSEC_PREFIX}}": _WHSEC,
    "{{TEST_CONCAT_WHSEC_BODY1}}": "51CorpusConcatWebhook",
    "{{TEST_CONCAT_WHSEC_BODY2}}": "SecretAbCdEf02",
    "{{TEST_CONCAT_STRIPE_PREFIX}}": _STRIPE_LIVE,
    "{{TEST_CONCAT_STRIPE_BODY}}": "51CorpusPlainEnvSecretKeyAbCdEf01",
}

_SORTED_PLACEHOLDERS = sorted(PLACEHOLDER_VALUES.items(), key=lambda item: -len(item[0]))


def materialize_text(text: str) -> str:
    """Substitute all synthetic placeholders in ``text``."""
    for placeholder, value in _SORTED_PLACEHOLDERS:
        if placeholder in text:
            text = text.replace(placeholder, value)
    return text


def materialize_file(src: Path, dest: Path) -> Path:
    """Write a placeholder-substituted copy of a UTF-8 text file to ``dest``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(materialize_text(src.read_text(encoding="utf-8")), encoding="utf-8")
    return dest


def materialize_tree(src_dir: Path, dest_dir: Path) -> Path:
    """Copy a directory tree with placeholders substituted in all text files."""
    src_dir = Path(src_dir)
    dest_dir = Path(dest_dir)
    for path in sorted(p for p in src_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(src_dir)
        target = dest_dir / rel
        materialize_file(path, target)
    return dest_dir
