"""UPI fraud detection training pipeline.

UPI inputs may be either a bare UPI id (``handle@provider``) or a
``upi://pay?...`` payload, optionally accompanied by contextual message text.
The model combines:
* structural features of the handle / provider,
* a TF-IDF representation of the contextual text.

The default estimator is Logistic Regression over the combined feature space.
"""

from __future__ import annotations

import logging
import re
import time

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from .common import binarise, compute_metrics, dedupe, stratified_split

logger = logging.getLogger("aegis.ml.upi")

UPI_ID_RE = re.compile(r"^[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}$")

KNOWN_PSP = {
    "ybl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "ibl", "axl",
    "apl", "upi", "sbi", "hdfcbank", "icici", "axisbank", "kotak", "fbl",
    "indus", "yapl", "rapl", "barodampay", "cnrb", "pnb", "idfcbank",
    "federal", "airtel", "jio", "yesbank", "bandhan", "aubank", "dbs",
    "equitas", "kmbl",
}

IMPERSONATION_TOKENS = (
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bankofbaroda", "paytm",
    "phonepe", "gpay", "googlepay", "amazonpay", "irctc", "lic", "epfo",
    "incometax", "police", "refund", "customercare", "support", "helpline",
    "official",
)

STRUCTURAL_FEATURES = [
    "valid_format",
    "handle_length",
    "handle_digit_ratio",
    "provider_known",
    "provider_length",
    "impersonation_in_handle",
    "has_amount",
    "has_note",
    "has_merchant_code",
]


def parse_upi_input(raw: str) -> tuple[str, str]:
    """Split a UPI input into ``(upi_id, context_text)``.

    Accepts:
    * ``handle@provider``
    * ``upi://pay?pa=...&pn=...&am=...&tn=...``
    * free text containing a UPI id (extracted).
    """
    raw = (raw or "").strip()
    context = raw
    upi_id = ""
    if raw.lower().startswith("upi://"):
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(raw)
        params = {k: v[0] for k, v in parse_qs(parts.query).items() if v}
        upi_id = (params.get("pa") or "").strip().lower()
        note = (params.get("tn") or params.get("pn") or "").strip()
        context = note
    else:
        m = re.search(r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", raw)
        if m:
            upi_id = m.group(0).lower()
            context = raw.replace(m.group(0), " ")
    return upi_id, context


def structural_features(upi_id: str, context: str) -> list[float]:
    if not upi_id:
        handle = ""
        provider = ""
        valid = 0
    else:
        valid = 1 if UPI_ID_RE.match(upi_id) else 0
        handle, _, provider = upi_id.partition("@")
    handle_len = len(handle)
    digit_ratio = (sum(c.isdigit() for c in handle) / handle_len) if handle_len else 0.0
    provider_known = 1 if provider.lower() in KNOWN_PSP else 0
    imp = 1 if any(tok in handle.lower() for tok in IMPERSONATION_TOKENS) else 0
    has_amount = 1 if re.search(r"(?:am|amount)=\d", context, re.I) else 0
    has_note = 1 if ("tn=" in context.lower() or len(context) > 20) else 0
    has_mc = 1 if "mc=" in context.lower() else 0
    return [
        float(valid),
        float(handle_len),
        float(digit_ratio),
        float(provider_known),
        float(len(provider)),
        float(imp),
        float(has_amount),
        float(has_note),
        float(has_mc),
    ]


def train_upi_classifier(
    records: list[tuple[str, str]],
    *,
    test_size: float = 0.2,
    val_size: float = 0.1,
    random_state: int = 42,
    max_features: int = 8000,
) -> dict:
    """Train a UPI fraud classifier.

    Each record's payload may be a UPI id, a ``upi://`` payload, or free text
    with an embedded UPI id.
    """
    records = dedupe(records)
    if len(records) < 10:
        raise ValueError("Need at least 10 deduplicated UPI samples to train.")
    labels = {lbl for _, lbl in records}
    if len(labels) < 2:
        raise ValueError("Need at least 2 distinct classes to train.")

    parsed = [(parse_upi_input(p), lbl) for p, lbl in records]

    X_train_raw, X_val_raw, X_test_raw, y_train, y_val, y_test = stratified_split(
        [(p, lbl) for (p, lbl) in [(payload, lbl) for payload, lbl in records]],
        test_size=test_size, val_size=val_size, random_state=random_state,
    )

    def featurise(raw_items):
        upis = []
        texts = []
        structs = []
        for raw in raw_items:
            upi, ctx = parse_upi_input(raw)
            upis.append(upi)
            texts.append(ctx or upi)
            structs.append(structural_features(upi, ctx))
        return upis, texts, np.array(structs, dtype=float)

    _, train_texts, Xtr_struct = featurise(X_train_raw)
    _, val_texts, Xva_struct = featurise(X_val_raw)
    _, test_texts, Xte_struct = featurise(X_test_raw)

    tfidf = TfidfVectorizer(
        analyzer="char_wb", ngram_range=(3, 5), max_features=max_features,
        min_df=1, sublinear_tf=True,
    )
    Xtr_tfidf = tfidf.fit_transform(train_texts)
    Xva_tfidf = tfidf.transform(val_texts)
    Xte_tfidf = tfidf.transform(test_texts)

    Xtr = hstack([Xtr_tfidf, Xtr_struct]).tocsr()
    Xva = hstack([Xva_tfidf, Xva_struct]).tocsr()
    Xte = hstack([Xte_tfidf, Xte_struct]).tocsr()

    clf = LogisticRegression(
        C=1.0, class_weight="balanced", max_iter=3000, solver="liblinear"
    )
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
            if str(cls).upper() in {"FRAUD", "SCAM", "MALICIOUS", "PHISHING", "SUSPICIOUS"}:
                pos_idx = idx
                break
        if pos_idx is not None:
            y_score = probs[:, pos_idx]

    metrics = compute_metrics(y_test, y_test_pred, y_score=y_score)
    metrics["val_accuracy"] = float(np.mean(np.array(y_val_pred) == np.array(y_val)))

    config = {
        "estimator": "logistic",
        "test_size": test_size,
        "val_size": val_size,
        "random_state": random_state,
        "train_size": len(X_train_raw),
        "val_size_count": len(X_val_raw),
        "test_size_count": len(X_test_raw),
        "structural_features": STRUCTURAL_FEATURES,
        "classes": sorted(set(y_train)),
    }

    return {
        # Bundle the tf-idf vectorizer with the classifier so inference can
        # reproduce the exact feature pipeline.
        "model": {"clf": clf, "tfidf": tfidf},
        "metrics": metrics,
        "config": config,
        "duration_seconds": round(train_duration, 3),
        "feature_count": Xtr.shape[1],
    }
