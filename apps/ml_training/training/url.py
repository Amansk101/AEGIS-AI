"""URL phishing feature extraction and training.

The feature extractor here mirrors the structural signals used by the existing
deterministic URL detector (``apps/scanner/detectors/url.py``) so the ML model
learns from the same evidence the rules already use — but as a learned,
calibrated classifier rather than fixed weights.

Features are a mix of boolean, count and continuous signals. The model is a
tree ensemble (Random Forest by default; Gradient Boosting when available).
"""

from __future__ import annotations

import logging
import math
import time
from urllib.parse import urlsplit

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression

from apps.scanner.detectors.url import (
    HIGH_RISK_TLDS,
    OFFICIAL_DOMAINS,
    PHISHING_PATH_WORDS,
    SHORTENERS,
    registrable_domain,
)
from apps.risk_engine.text import is_ipv4, shannon_entropy

from .common import compute_metrics, dedupe, stratified_split

logger = logging.getLogger("aegis.ml.url")

VALID_MODELS = {"random_forest", "gradient_boosting", "logistic"}

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "subdomain_count",
    "tld_high_risk",
    "is_ip",
    "is_shortener",
    "is_https",
    "path_login_keyword",
    "query_count",
    "path_entropy",
    "domain_entropy",
    "digit_ratio",
    "hyphen_count",
    "dot_count",
    "has_at",
    "has_port",
    "is_punycode",
    "lookalike_brand",
    "dangerous_ext",
    "excessive_subdomains",
    "suspicious_keyword_count",
    "host_is_numeric_heavy",
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "@": "a", "$": "s"})


def _lookalike(host: str, registrable: str) -> int:
    haystack = host.lower()
    collapsed = haystack.replace("-", "").replace(".", "")
    leet_collapsed = collapsed.translate(_LEET_MAP)
    for brand, allowed in OFFICIAL_DOMAINS.items():
        if registrable in allowed:
            continue
        phrase = brand.replace(" ", "")
        if phrase in collapsed or phrase in leet_collapsed:
            return 1
    reg_label = (registrable.split(".")[0] if registrable else "").translate(_LEET_MAP)
    if len(reg_label) >= 4:
        for brand, allowed in OFFICIAL_DOMAINS.items():
            if registrable in allowed:
                continue
            for official in allowed:
                official_label = official.split(".")[0]
                if len(official_label) < 4:
                    continue
                if 1 <= _levenshtein(reg_label, official_label) <= (1 if len(official_label) <= 5 else 2):
                    return 1
    return 0


def extract_url_features(url: str) -> list[float]:
    """Return a fixed-length feature vector for a single URL."""
    raw = (url or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return [0.0] * len(FEATURE_NAMES)

    host = (parts.hostname or "").lower()
    registrable = registrable_domain(host)
    labels = host.split(".") if host else []
    tld = labels[-1] if labels else ""
    path = parts.path or ""
    query = parts.query or ""

    is_ip = 1 if is_ipv4(host) else 0
    is_shortener = 1 if (registrable in SHORTENERS or host in SHORTENERS) else 0
    is_https = 1 if parts.scheme == "https" else 0
    has_at = 1 if "@" in (parts.netloc or "") else 0
    try:
        has_port = 1 if (parts.port and parts.port not in {80, 443}) else 0
    except ValueError:
        has_port = 0
    is_punycode = 1 if "xn--" in host else 0
    lookalike = _lookalike(host, registrable)
    tld_high_risk = 1 if tld in HIGH_RISK_TLDS else 0

    suspicious_count = sum(1 for w in PHISHING_PATH_WORDS if w in (host + path).lower())
    path_login_keyword = 1 if suspicious_count > 0 else 0

    leftmost = labels[0] if labels else ""
    domain_entropy = round(shannon_entropy(leftmost), 4) if leftmost else 0.0
    path_entropy = round(shannon_entropy(path), 4) if path else 0.0

    digit_ratio = (sum(c.isdigit() for c in host) / len(host)) if host else 0.0
    host_numeric_heavy = 1 if (len(host) >= 8 and digit_ratio > 0.5) else 0

    dangerous_ext = 0
    lowered_path = path.lower()
    for ext in (".exe", ".apk", ".scr", ".bat", ".js", ".jar", ".msi", ".ps1"):
        if lowered_path.endswith(ext):
            dangerous_ext = 1
            break

    return [
        float(len(raw)),
        float(len(host)),
        float(max(0, len(labels) - 2)),
        float(tld_high_risk),
        float(is_ip),
        float(is_shortener),
        float(is_https),
        float(path_login_keyword),
        float(query.count("&") + (1 if query else 0)),
        float(path_entropy),
        float(domain_entropy),
        float(digit_ratio),
        float(host.count("-")),
        float(host.count(".")),
        float(has_at),
        float(has_port),
        float(is_punycode),
        float(lookalike),
        float(dangerous_ext),
        float(1 if len(labels) >= 5 else 0),
        float(suspicious_count),
        float(host_numeric_heavy),
    ]


def build_feature_matrix(urls: list[str]) -> np.ndarray:
    return np.array([extract_url_features(u) for u in urls], dtype=float)


def _build_model(model_type: str, random_state: int):
    if model_type == "gradient_boosting":
        return GradientBoostingClassifier(
            n_estimators=200, max_depth=4, learning_rate=0.1, random_state=random_state
        )
    if model_type == "logistic":
        return LogisticRegression(max_iter=2000, class_weight="balanced", solver="liblinear")
    return RandomForestClassifier(
        n_estimators=300, max_depth=None, class_weight="balanced", random_state=random_state, n_jobs=-1
    )


def train_url_classifier(
    records: list[tuple[str, str]],
    *,
    model_type: str = "random_forest",
    test_size: float = 0.2,
    val_size: float = 0.1,
    random_state: int = 42,
) -> dict:
    """Train a URL phishing classifier on extracted structural features."""
    if model_type not in VALID_MODELS:
        raise ValueError(f"Unknown model type '{model_type}'. Choose from {VALID_MODELS}.")

    records = dedupe(records)
    if len(records) < 10:
        raise ValueError("Need at least 10 deduplicated URLs to train.")
    labels = {lbl for _, lbl in records}
    if len(labels) < 2:
        raise ValueError("Need at least 2 distinct classes to train.")

    # Domain-based split is preferred when possible: for simplicity here we use
    # stratified split on the (already deduped) URL strings. Callers that want
    # domain-based splitting should pass a pre-grouped dataset.
    X_train, X_val, X_test, y_train, y_val, y_test = stratified_split(
        records, test_size=test_size, val_size=val_size, random_state=random_state
    )

    logger.info(
        "URL training: train=%d val=%d test=%d classes=%s",
        len(X_train), len(X_val), len(X_test), sorted(set(y_train)),
    )

    Xtr = build_feature_matrix(X_train)
    Xva = build_feature_matrix(X_val)
    Xte = build_feature_matrix(X_test)

    clf = _build_model(model_type, random_state)
    start = time.perf_counter()
    clf.fit(Xtr, y_train)
    train_duration = time.perf_counter() - start

    y_val_pred = clf.predict(Xva)
    y_test_pred = clf.predict(Xte)
    y_score = None
    if hasattr(clf, "predict_proba"):
        probs = clf.predict_proba(Xte)
        classes = list(clf.classes_)
        pos_idx = None
        for idx, cls in enumerate(classes):
            if str(cls).upper() in {"PHISHING", "MALICIOUS", "FRAUD", "SCAM", "SUSPICIOUS"}:
                pos_idx = idx
                break
        if pos_idx is not None:
            y_score = probs[:, pos_idx]

    metrics = compute_metrics(y_test, y_test_pred, y_score=y_score)
    metrics["val_accuracy"] = float(np.mean(np.array(y_val_pred) == np.array(y_val)))

    config = {
        "model_type": model_type,
        "test_size": test_size,
        "val_size": val_size,
        "random_state": random_state,
        "train_size": len(X_train),
        "val_size_count": len(X_val),
        "test_size_count": len(X_test),
        "feature_names": FEATURE_NAMES,
        "classes": sorted(set(y_train)),
    }

    return {
        "model": clf,
        "metrics": metrics,
        "config": config,
        "duration_seconds": round(train_duration, 3),
        "feature_count": len(FEATURE_NAMES),
    }
