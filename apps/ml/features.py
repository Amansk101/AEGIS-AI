"""Deterministic feature extraction for each ML modality.

Feature extraction is pure and dependency-free apart from NumPy: given the same
input it always produces the same vector. The extractors are implemented as
scikit-learn transformers (``BaseEstimator`` + ``TransformerMixin``) so they can
be embedded inside a persisted :class:`~sklearn.pipeline.Pipeline`. Because the
classes live at module level they remain importable when a model is loaded back
from disk.
"""

from __future__ import annotations

import json
import re
import unicodedata
from urllib.parse import unquote, urlsplit

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from apps.risk_engine.text import shannon_entropy
from apps.scanner.detectors.url import (
    DANGEROUS_EXTENSIONS,
    HIGH_RISK_TLDS,
    PHISHING_PATH_WORDS,
    SHORTENERS,
    _has_dangerous_extension,
    _lookalike_brand,
    normalise_url,
    registrable_domain,
)
from apps.scanner.detectors.upi import IMPERSONATED_ENTITIES, KNOWN_PSP_HANDLES

_WS_RE = re.compile(r"\s+")
_COMBINING_RE = re.compile(r"[\u0300-\u036f]")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def normalise_text(value: str) -> str:
    """Unicode-normalised, lowercased, whitespace-collapsed text.

    Applies NFKC normalisation (so full-width and Devanagari variants collapse)
    and strips combining marks used to evade keyword matching.
    """
    if not value:
        return ""
    decomposed = unicodedata.normalize("NFKC", value)
    stripped = _COMBINING_RE.sub("", decomposed)
    return _WS_RE.sub(" ", stripped).strip().lower()


# --------------------------------------------------------------------------- #
# URL features
# --------------------------------------------------------------------------- #
URL_FEATURE_NAMES = [
    "url_length",
    "host_length",
    "registrable_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "special_char_count",
    "host_entropy",
    "url_entropy",
    "is_https",
    "is_ip_host",
    "is_shortener",
    "has_punycode",
    "has_at_symbol",
    "has_nonstandard_port",
    "high_risk_tld",
    "phishing_keyword_count",
    "has_login_keyword",
    "dangerous_extension",
    "hyphen_in_domain",
    "num_query_params",
    "path_token_count",
    "digit_heavy_domain",
    "lookalike_brand",
    "percent_encoded_count",
    "longest_token_length",
]

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _is_ipv4(value: str) -> bool:
    if not value or not _IPV4_RE.match(value):
        return False
    try:
        return all(0 <= int(octet) <= 255 for octet in value.split("."))
    except ValueError:
        return False


def url_feature_vector(url: str) -> list[float]:
    """Return the fixed-order numeric feature vector for a single URL."""
    raw = normalise_url(str(url or ""))
    if not raw:
        return [0.0] * len(URL_FEATURE_NAMES)

    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    labels = host.split(".") if host else []
    registrable = registrable_domain(host)
    tld = labels[-1] if labels else ""
    path = parts.path or ""
    query = parts.query or ""

    try:
        port = parts.port
    except ValueError:
        port = None

    path_tokens = [tok for tok in re.split(r"[/\-_.]", path) if tok]
    longest_token = max((len(tok) for tok in path_tokens), default=0)
    lookalike, _kind = _lookalike_brand(host, registrable)
    extension = _has_dangerous_extension(path)

    decoded_path = unquote(path).lower()
    combined = f"{host}{path}".lower()
    phishing_hits = sum(1 for word in PHISHING_PATH_WORDS if word in combined)

    special = sum(1 for ch in raw if not ch.isalnum() and ch not in ".:/?#=&-_%")

    return [
        float(len(raw)),
        float(len(host)),
        float(len(registrable)),
        float(len(path)),
        float(len(query)),
        float(max(0, len(labels) - 2)),
        float(raw.count(".")),
        float(host.count("-")),
        float(sum(ch.isdigit() for ch in raw)),
        float(sum(ch.isdigit() for ch in raw) / len(raw)) if raw else 0.0,
        float(special),
        float(shannon_entropy(host)) if host else 0.0,
        float(shannon_entropy(raw)),
        1.0 if parts.scheme == "https" else 0.0,
        1.0 if _is_ipv4(host) else 0.0,
        1.0 if (registrable in SHORTENERS or host in SHORTENERS) else 0.0,
        1.0 if "xn--" in host else 0.0,
        1.0 if "@" in (parts.netloc or "") else 0.0,
        1.0 if (port and port not in {80, 443}) else 0.0,
        1.0 if tld in HIGH_RISK_TLDS else 0.0,
        float(phishing_hits),
        1.0 if any(w in combined for w in ("login", "signin", "sign-in", "verify")) else 0.0,
        1.0 if extension else 0.0,
        1.0 if registrable.count("-") >= 1 else 0.0,
        float(len(parts.query.split("&")) if query else 0),
        float(len(path_tokens)),
        1.0 if sum(ch.isdigit() for ch in registrable) >= 4 else 0.0,
        1.0 if lookalike else 0.0,
        float(decoded_path.count("%")),
        float(longest_token),
    ]


# --------------------------------------------------------------------------- #
# UPI features
# --------------------------------------------------------------------------- #
UPI_FEATURE_NAMES = [
    "is_valid_upi",
    "handle_length",
    "provider_known",
    "handle_digit_ratio",
    "handle_digit_count",
    "handle_has_hyphen",
    "handle_has_dot",
    "impersonation_entity",
    "context_length",
    "context_word_count",
    "context_has_collect",
    "context_has_pin",
    "context_has_urgent",
    "context_has_refund",
    "context_has_kyc",
    "context_has_otp",
]

_UPI_RE = re.compile(r"^[a-z0-9.\-_]{2,256}@[a-z][a-z0-9.\-_]{1,64}$", re.IGNORECASE)
_CTX_COLLECT = ("collect", "approve the request", "money request", "request money", "upi request")
_CTX_PIN = ("pin", "mpin", "m-pin")
_CTX_URGENT = ("immediately", "urgent", "right now", "asap", "today itself", "within 24")
_CTX_REFUND = ("refund", "cashback", "cash back", "reversal")
_CTX_KYC = ("kyc", "re-kyc", "reverification", "re-verification")
_CTX_OTP = ("otp", "one time password", "verification code", "security code")


def split_upi_record(record: str) -> tuple[str, str]:
    """Split a stored UPI record ``"handle@psp || context"`` into its parts."""
    text = str(record or "")
    if "||" in text:
        uip, _, ctx = text.partition("||")
        return uip.strip().lower(), ctx.strip()
    return text.strip().lower(), ""


def upi_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for a UPI record."""
    upi_id, context = split_upi_record(record)
    handle, _, provider = upi_id.partition("@")
    valid = bool(_UPI_RE.match(upi_id)) and "@" in upi_id
    ctx_norm = normalise_text(context)

    def has(terms) -> float:
        return 1.0 if any(term in ctx_norm for term in terms) else 0.0

    return [
        1.0 if valid else 0.0,
        float(len(handle)),
        1.0 if provider in KNOWN_PSP_HANDLES else 0.0,
        float(sum(ch.isdigit() for ch in handle) / len(handle)) if handle else 0.0,
        float(sum(ch.isdigit() for ch in handle)),
        1.0 if "-" in handle else 0.0,
        1.0 if "." in handle else 0.0,
        1.0 if any(entity in handle for entity in IMPERSONATED_ENTITIES) else 0.0,
        float(len(context)),
        float(len(ctx_norm.split())),
        has(_CTX_COLLECT),
        has(_CTX_PIN),
        has(_CTX_URGENT),
        has(_CTX_REFUND),
        has(_CTX_KYC),
        has(_CTX_OTP),
    ]


# --------------------------------------------------------------------------- #
# scikit-learn transformers
# --------------------------------------------------------------------------- #
class TextNormalizer(BaseEstimator, TransformerMixin):
    """Apply :func:`normalise_text` to every document in an iterable."""

    def fit(self, X, y=None):  # noqa: N803 - sklearn API
        return self

    def transform(self, X):  # noqa: N803 - sklearn API
        return [normalise_text(str(item)) for item in X]


class UrlFeatureExtractor(BaseEstimator, TransformerMixin):
    """Turn raw URLs into a dense numeric feature matrix."""

    def __init__(self):
        self.feature_names = list(URL_FEATURE_NAMES)

    def fit(self, X, y=None):  # noqa: N803 - sklearn API
        return self

    def get_feature_names_out(self, input_features=None):
        return np.asarray(URL_FEATURE_NAMES, dtype=object)

    def transform(self, X):  # noqa: N803 - sklearn API
        rows = [url_feature_vector(item) for item in X]
        return np.asarray(rows, dtype=float)


class UpiFeatureExtractor(BaseEstimator, TransformerMixin):
    """Turn raw UPI records into a dense numeric feature matrix."""

    def __init__(self):
        self.feature_names = list(UPI_FEATURE_NAMES)

    def fit(self, X, y=None):  # noqa: N803 - sklearn API
        return self

    def get_feature_names_out(self, input_features=None):
        return np.asarray(UPI_FEATURE_NAMES, dtype=object)

    def transform(self, X):  # noqa: N803 - sklearn API
        rows = [upi_feature_vector(item) for item in X]
        return np.asarray(rows, dtype=float)


# --------------------------------------------------------------------------- #
# Voice features (transcripts produced by the speech recogniser)
# --------------------------------------------------------------------------- #
VOICE_FEATURE_NAMES = [
    "transcript_length",
    "word_count",
    "digit_count",
    "has_urgency",
    "has_authority",
    "has_payment",
    "has_otp",
    "has_threat",
    "has_isolation",
    "has_account_block",
    "has_refund",
    "has_kyc",
    "has_digital_arrest",
    "has_customer_care",
    "has_lottery",
    "has_investment",
    "keyword_hits",
    "devanagari_ratio",
]

_VOICE_TERMS = {
    "has_urgency": ("immediately", "urgent", "right now", "asap", "within 24", "turant", "abhi", "jaldi"),
    "has_authority": (
        "income tax", "cbi", "police", "customs", "rbi", "trai", "government",
        "narcotics", "enforcement directorate", "cyber cell", "crime branch",
    ),
    "has_payment": ("pay", "transfer", "send the money", "payment", "amount", "funds", "paisa", "paise"),
    "has_otp": ("otp", "one time password", "verification code", "cvv", "upi pin", "mpin"),
    "has_threat": ("arrest", "legal action", "case filed", "fir", "jail", "penalty", "prosecution", "warrant"),
    "has_isolation": (
        "do not tell", "don't tell", "keep this confidential", "do not inform", "secret",
        "kisi ko na batao", "do not disconnect", "stay on the call",
    ),
    "has_account_block": ("account will be blocked", "account blocked", "freeze", "suspend your account", "deactivate"),
    "has_refund": ("refund", "cashback", "reversal", "money back"),
    "has_kyc": ("kyc", "re-kyc", "reverification", "video kyc", "identity verification"),
    "has_digital_arrest": ("digital arrest", "digital custody", "virtual arrest", "video arrest"),
    "has_customer_care": ("customer care", "helpline", "support executive", "toll free", "customer support"),
    "has_lottery": ("lottery", "prize", "jackpot", "winner", "lucky draw", "kbc"),
    "has_investment": ("investment", "trading", "crypto", "returns", "profit", "double your money", "stock tip"),
}


def voice_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for a voice transcript."""
    text = str(record or "")
    if text.strip().startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                text = str(data.get("transcript") or data.get("text") or text)
        except json.JSONDecodeError:
            pass
    norm = normalise_text(text)
    words = norm.split()
    devanagari = sum(1 for ch in text if "\u0900" <= ch <= "\u097f")

    def has(terms) -> float:
        return 1.0 if any(term in norm for term in terms) else 0.0

    hits = sum(1 for terms in _VOICE_TERMS.values() if any(term in norm for term in terms))
    return [
        float(len(text)),
        float(len(words)),
        float(sum(ch.isdigit() for ch in text)),
        has(_VOICE_TERMS["has_urgency"]),
        has(_VOICE_TERMS["has_authority"]),
        has(_VOICE_TERMS["has_payment"]),
        has(_VOICE_TERMS["has_otp"]),
        has(_VOICE_TERMS["has_threat"]),
        has(_VOICE_TERMS["has_isolation"]),
        has(_VOICE_TERMS["has_account_block"]),
        has(_VOICE_TERMS["has_refund"]),
        has(_VOICE_TERMS["has_kyc"]),
        has(_VOICE_TERMS["has_digital_arrest"]),
        has(_VOICE_TERMS["has_customer_care"]),
        has(_VOICE_TERMS["has_lottery"]),
        has(_VOICE_TERMS["has_investment"]),
        float(hits),
        float(devanagari / len(text)) if text else 0.0,
    ]


# --------------------------------------------------------------------------- #
# Image features (derived from OCR-extracted screenshot text)
# --------------------------------------------------------------------------- #
IMAGE_FEATURE_NAMES = [
    "text_length",
    "word_count",
    "digit_count",
    "has_amount",
    "has_credited",
    "has_debited",
    "has_success",
    "has_balance",
    "has_ref_number",
    "has_upi",
    "has_urgent",
    "has_bank_name",
    "keyword_hits",
    "has_currency_symbol",
]

_IMAGE_TERMS = {
    "has_credited": ("credited", "credit of", "received", "you got"),
    "has_debited": ("debited", "debit of", "withdrawn", "withdrawal"),
    "has_success": ("successful", "success", "completed", "payment done", "txn success"),
    "has_balance": ("balance", "available bal", "a/c bal", "avl bal"),
    "has_ref_number": ("ref no", "utr", "transaction id", "txn id", "reference number", "rrn"),
    "has_upi": ("upi", "@ok", "@ybl", "@paytm", "@oksbi", "vpa", "phonepe", "gpay"),
    "has_urgent": ("immediately", "urgent", "act now", "expires", "last chance"),
    "has_bank_name": ("sbi", "hdfc", "icici", "axis", "kotak", "pnb", "paytm", "phonepe", "gpay", "bob"),
}
_IMAGE_AMOUNT_RE = re.compile(r"(?:₹|rs\.?\s?\d|inr\s?\d|\d+(?:\.\d+)?\s?(?:rupees|rs\b))", re.IGNORECASE)
_IMAGE_KEYWORDS = (
    "kyc", "refund", "cashback", "prize", "lucky", "winner", "otp", "pin", "verify",
    "suspend", "blocked", "expire", "claim", "urgent",
)


def image_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for OCR-extracted text."""
    text = str(record or "")
    if text.strip().startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                text = str(data.get("text") or data.get("ocr_text") or text)
        except json.JSONDecodeError:
            pass
    norm = normalise_text(text)

    def has(terms) -> float:
        return 1.0 if any(term in norm for term in terms) else 0.0

    return [
        float(len(text)),
        float(len(norm.split())),
        float(sum(ch.isdigit() for ch in text)),
        1.0 if _IMAGE_AMOUNT_RE.search(text) else 0.0,
        has(_IMAGE_TERMS["has_credited"]),
        has(_IMAGE_TERMS["has_debited"]),
        has(_IMAGE_TERMS["has_success"]),
        has(_IMAGE_TERMS["has_balance"]),
        has(_IMAGE_TERMS["has_ref_number"]),
        has(_IMAGE_TERMS["has_upi"]),
        has(_IMAGE_TERMS["has_urgent"]),
        has(_IMAGE_TERMS["has_bank_name"]),
        float(sum(1 for term in _IMAGE_KEYWORDS if term in norm)),
        1.0 if ("₹" in text or re.search(r"\brs\b", norm)) else 0.0,
    ]


# --------------------------------------------------------------------------- #
# QR features (decoded payloads)
# --------------------------------------------------------------------------- #
QR_FEATURE_NAMES = [
    "payload_length",
    "payload_entropy",
    "is_url",
    "is_upi",
    "is_plain_text",
    "url_high_risk_tld",
    "url_ip_host",
    "url_login_keyword",
    "url_lookalike",
    "url_shortener",
    "upi_valid",
    "upi_provider_known",
    "upi_impersonation",
    "amount_present",
    "keyword_hits",
    "has_at_symbol",
    "digit_count",
]

_QR_KEYWORDS = ("pay", "scan", "prize", "win", "cash", "refund", "kyc", "urgent", "verify", "collect", "claim")
_QR_AMOUNT_RE = re.compile(r"(?:₹|rs\.?\s?\d|inr\s?\d|\d+(?:\.\d+)?\s?(?:rupees|rs\b))", re.IGNORECASE)
_QR_UPI_URI_RE = re.compile(r"^upi://", re.IGNORECASE)
_QR_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def qr_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for a decoded QR payload."""
    payload = str(record or "").strip()
    if not payload:
        return [0.0] * len(QR_FEATURE_NAMES)

    norm = normalise_text(payload)
    is_upi = bool(_QR_UPI_URI_RE.match(payload)) or ("pa=" in payload.lower() and "upi" in payload.lower())
    is_url = (not is_upi) and bool(_QR_SCHEME_RE.match(payload) or "http" in payload.lower())
    is_plain = not is_url and not is_upi

    url_map = dict(zip(URL_FEATURE_NAMES, url_feature_vector(payload if is_url else "")))
    upi_map = dict(zip(UPI_FEATURE_NAMES, upi_feature_vector(payload if is_upi else "")))

    return [
        float(len(payload)),
        float(shannon_entropy(payload)),
        1.0 if is_url else 0.0,
        1.0 if is_upi else 0.0,
        1.0 if is_plain else 0.0,
        url_map["high_risk_tld"],
        url_map["is_ip_host"],
        url_map["has_login_keyword"],
        url_map["lookalike_brand"],
        url_map["is_shortener"],
        upi_map["is_valid_upi"],
        upi_map["provider_known"],
        upi_map["impersonation_entity"],
        1.0 if _QR_AMOUNT_RE.search(payload) else 0.0,
        float(sum(1 for term in _QR_KEYWORDS if term in norm)),
        1.0 if "@" in payload else 0.0,
        float(sum(ch.isdigit() for ch in payload)),
    ]


# --------------------------------------------------------------------------- #
# File-metadata features (JSON metadata of an uploaded file)
# --------------------------------------------------------------------------- #
FILE_FEATURE_NAMES = [
    "filename_length",
    "extension_executable",
    "extension_archive",
    "extension_script",
    "extension_macro_office",
    "has_double_extension",
    "no_extension",
    "size_log",
    "mime_extension_mismatch",
    "filename_entropy",
    "digit_count",
    "dot_count",
    "has_unicode",
]

_FILE_EXEC_EXT = {"exe", "dll", "scr", "com", "bat", "cmd", "msi", "apk", "jar", "vbs", "ps1", "sh"}
_FILE_ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz", "iso", "cab"}
_FILE_SCRIPT_EXT = {"js", "vbs", "ps1", "sh", "py", "hta", "wsf"}
_FILE_MACRO_EXT = {"docm", "xlsm", "pptm", "doc", "xls", "ppt"}
_MIME_BY_EXT = {
    "pdf": "application/pdf",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "txt": "text/plain",
    "csv": "text/csv",
    "zip": "application/zip",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}


def _metadata_dict(record: str) -> dict:
    text = str(record or "").strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            return {}
    return {}


def file_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for file metadata."""
    data = _metadata_dict(record)
    filename = str(data.get("filename") or data.get("name") or record or "")
    mime = str(data.get("mime") or data.get("declared_mime") or data.get("content_type") or "").lower()
    try:
        size = float(data.get("size") or 0)
    except (TypeError, ValueError):
        size = 0.0

    stem = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    parts = [p for p in stem.lower().split(".") if p]
    extension = parts[-1] if len(parts) > 1 else ""
    double_ext = len(parts) >= 3 and extension in (_FILE_EXEC_EXT | _FILE_SCRIPT_EXT | _FILE_ARCHIVE_EXT)
    expected_mime = _MIME_BY_EXT.get(extension, "")
    mismatch = bool(mime and expected_mime and not mime.startswith(expected_mime.split("/")[0]))

    return [
        float(len(filename)),
        1.0 if extension in _FILE_EXEC_EXT else 0.0,
        1.0 if extension in _FILE_ARCHIVE_EXT else 0.0,
        1.0 if extension in _FILE_SCRIPT_EXT else 0.0,
        1.0 if extension in _FILE_MACRO_EXT else 0.0,
        1.0 if double_ext else 0.0,
        1.0 if not extension else 0.0,
        float(np.log1p(max(0.0, size))),
        1.0 if mismatch else 0.0,
        float(shannon_entropy(stem)) if stem else 0.0,
        float(sum(ch.isdigit() for ch in filename)),
        float(filename.count(".")),
        1.0 if any(ord(ch) > 127 for ch in filename) else 0.0,
    ]


# --------------------------------------------------------------------------- #
# Multimodal features (sub-model signal vector supplied as JSON)
# --------------------------------------------------------------------------- #
MULTIMODAL_FEATURE_NAMES = [
    "url_score",
    "upi_score",
    "text_score",
    "qr_score",
    "image_score",
    "voice_score",
    "file_score",
    "max_score",
    "mean_score",
    "num_above_half",
    "num_signals",
    "score_range",
]

_MULTIMODAL_KEYS = ("url", "upi", "text", "qr", "image", "voice", "file")


def multimodal_feature_vector(record: str) -> list[float]:
    """Return the fixed-order numeric feature vector for a multimodal signal set.

    The payload is a JSON object of per-modality threat probabilities, e.g.
    ``{"url_score": 0.9, "text_score": 0.8}``. Missing signals default to 0.
    """
    data = _metadata_dict(record)
    values: list[float] = []
    for key in _MULTIMODAL_KEYS:
        raw = data.get(f"{key}_score", data.get(key, 0.0))
        try:
            values.append(float(raw))
        except (TypeError, ValueError):
            values.append(0.0)
    present = [value for value in values if value > 0.0]
    max_score = max(values) if values else 0.0
    mean_score = (sum(values) / len(values)) if values else 0.0
    return values + [
        float(max_score),
        float(mean_score),
        float(sum(1 for value in values if value >= 0.5)),
        float(len(present)),
        float((max(values) - min(values)) if values else 0.0),
    ]


# --------------------------------------------------------------------------- #
# Generic modality extractor
# --------------------------------------------------------------------------- #
FEATURE_NAMES_BY_MODALITY = {
    "IMAGE": IMAGE_FEATURE_NAMES,
    "QR": QR_FEATURE_NAMES,
    "VOICE": VOICE_FEATURE_NAMES,
    "FILE": FILE_FEATURE_NAMES,
    "MULTIMODAL": MULTIMODAL_FEATURE_NAMES,
}

_FEATURE_BUILDERS = {
    "IMAGE": image_feature_vector,
    "QR": qr_feature_vector,
    "VOICE": voice_feature_vector,
    "FILE": file_feature_vector,
    "MULTIMODAL": multimodal_feature_vector,
}


class ModalityFeatureExtractor(BaseEstimator, TransformerMixin):
    """Turn raw modality payloads into a dense numeric feature matrix.

    One estimator class serves several modalities; the concrete builder is
    resolved from :data:`_FEATURE_BUILDERS` at transform time so the persisted
    pipeline stays importable from disk.
    """

    def __init__(self, modality: str = "", feature_names=None):
        self.modality = modality
        self.feature_names = list(feature_names or FEATURE_NAMES_BY_MODALITY.get(modality, []))

    def fit(self, X, y=None):  # noqa: N803 - sklearn API
        return self

    def get_feature_names_out(self, input_features=None):
        return np.asarray(self.feature_names, dtype=object)

    def transform(self, X):  # noqa: N803 - sklearn API
        builder = _FEATURE_BUILDERS[self.modality]
        rows = [builder(str(item)) for item in X]
        return np.asarray(rows, dtype=float)
