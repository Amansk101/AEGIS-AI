"""Central ML inference orchestration.

This module is the bridge between trained models and the existing scanners.
It loads the active model for a modality, runs real inference, and returns
``Evidence`` objects (prediction, confidence, supporting text) that the central
risk engine can weight alongside deterministic rules.

Important design rules (from the AEGIS AI spec):
* The deterministic risk engine remains the final verdict authority.
* ML predictions contribute *evidence*, never an overriding verdict.
* If no model is trained/active for a modality, this returns no ML evidence
  and the scanner surfaces a "model not trained" limitation.
* No fake confidence is ever returned.
"""

from __future__ import annotations

import logging

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence

from .constants import ModelType
from .registry import get_active_model, load_active_estimator
from .training.text import preprocess_text
from .training.url import extract_url_features
from .training.upi import parse_upi_input, structural_features

import numpy as np
from scipy.sparse import hstack

logger = logging.getLogger("aegis.ml.inference")

MALICIOUS_LABELS = {"PHISHING", "SCAM", "FRAUD", "MALICIOUS", "SUSPICIOUS"}


def _confidence_to_weight(confidence: float, is_malicious: bool) -> int:
    """Map an ML confidence (0..1) and predicted class to an evidence weight.

    High confidence on a malicious prediction is strong evidence (up to HIGH);
    a benign prediction contributes a small negative-weight-free INFO note via
    the evidence weight being capped. The risk engine sums weights, so we keep
    malicious evidence proportional to confidence.
    """
    if not is_malicious:
        # Benign prediction: low informational weight, never HIGH on its own.
        return 8 if confidence > 0.8 else 0
    # Malicious: scale 0.5..0.99+ to LOW..HIGH.
    if confidence >= 0.9:
        return 30
    if confidence >= 0.75:
        return 18
    if confidence >= 0.6:
        return 10
    return 6


def predict_text(text: str) -> Evidence | None:
    """Run the active text model on free text. Returns an Evidence or None."""
    if not text or not text.strip():
        return None
    model, estimator = load_active_estimator(ModelType.TEXT_CLASSIFIER)
    if estimator is None:
        return None
    try:
        cleaned = preprocess_text(text)
        proba = estimator.predict_proba([cleaned])[0]
        classes = list(estimator.classes_)
        idx = int(np.argmax(proba))
        predicted = str(classes[idx])
        confidence = float(proba[idx])
        is_malicious = predicted.upper() in MALICIOUS_LABELS
        weight = _confidence_to_weight(confidence, is_malicious)
        return Evidence(
            key=f"ml_text_{model.version}",
            category=IndicatorCategory.CONTENT_ANOMALY,
            label=f"ML text model: {predicted}",
            description=(
                f"The active text classifier ({model.name} v{model.version}) predicted "
                f"'{predicted}' with {confidence*100:.1f}% confidence."
            ),
            weight=weight,
            confidence=confidence,
            snippet=text[:200],
            source=EvidenceSource.TEXT_ANALYSIS,
            severity="HIGH" if (is_malicious and confidence >= 0.75) else "LOW",
        )
    except Exception:
        logger.exception("Text model inference failed")
        return None


def predict_url(url: str) -> Evidence | None:
    model, estimator = load_active_estimator(ModelType.URL_CLASSIFIER)
    if estimator is None:
        return None
    try:
        feats = np.array(extract_url_features(url), dtype=float).reshape(1, -1)
        proba = estimator.predict_proba(feats)[0]
        classes = list(estimator.classes_)
        idx = int(np.argmax(proba))
        predicted = str(classes[idx])
        confidence = float(proba[idx])
        is_malicious = predicted.upper() in MALICIOUS_LABELS
        weight = _confidence_to_weight(confidence, is_malicious)
        return Evidence(
            key=f"ml_url_{model.version}",
            category=IndicatorCategory.SUSPICIOUS_URL,
            label=f"ML URL model: {predicted}",
            description=(
                f"The active URL classifier ({model.name} v{model.version}) predicted "
                f"'{predicted}' with {confidence*100:.1f}% confidence based on structural features."
            ),
            weight=weight,
            confidence=confidence,
            snippet=url[:200],
            source=EvidenceSource.TEXT_ANALYSIS,
            severity="HIGH" if (is_malicious and confidence >= 0.75) else "LOW",
        )
    except Exception:
        logger.exception("URL model inference failed")
        return None


def predict_upi(payload: str) -> Evidence | None:
    model, estimator = load_active_estimator(ModelType.UPI_CLASSIFIER)
    if estimator is None:
        return None
    # The UPI pipeline stores a dict {clf, tfidf}.
    if not isinstance(estimator, dict):
        return None
    clf = estimator.get("clf")
    tfidf = estimator.get("tfidf")
    if clf is None or tfidf is None:
        return None
    try:
        upi_id, context = parse_upi_input(payload)
        text = context or upi_id
        tfidf_feats = tfidf.transform([text])
        struct = np.array(structural_features(upi_id, context), dtype=float).reshape(1, -1)
        feats = hstack([tfidf_feats, struct]).tocsr()
        proba = clf.predict_proba(feats)[0]
        classes = list(clf.classes_)
        idx = int(np.argmax(proba))
        predicted = str(classes[idx])
        confidence = float(proba[idx])
        is_malicious = predicted.upper() in MALICIOUS_LABELS
        weight = _confidence_to_weight(confidence, is_malicious)
        return Evidence(
            key=f"ml_upi_{model.version}",
            category=IndicatorCategory.UPI_COLLECT_REQUEST,
            label=f"ML UPI model: {predicted}",
            description=(
                f"The active UPI classifier ({model.name} v{model.version}) predicted "
                f"'{predicted}' with {confidence*100:.1f}% confidence."
            ),
            weight=weight,
            confidence=confidence,
            snippet=payload[:200],
            source=EvidenceSource.TEXT_ANALYSIS,
            severity="HIGH" if (is_malicious and confidence >= 0.75) else "LOW",
        )
    except Exception:
        logger.exception("UPI model inference failed")
        return None


def is_model_active(model_type: str) -> bool:
    return get_active_model(model_type) is not None


def model_info(model_type: str) -> dict | None:
    """Return display info for the active model, or None if not trained."""
    model = get_active_model(model_type)
    if not model:
        return None
    return {
        "name": model.name,
        "version": model.version,
        "metrics": model.metrics or {},
        "created_at": model.created_at.isoformat() if model.created_at else None,
    }
