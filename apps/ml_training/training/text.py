"""Text scam detection training pipeline.

Real supervised training using TF-IDF features (word + char n-grams) and a
linear classifier. Defaults to Logistic Regression; a Linear SVM is offered as
an alternative. Preprocessing normalises whitespace and Unicode; language
detection is attempted at inference time (optional, graceful when unavailable).
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV

from .common import binarise, compute_metrics, dedupe, stratified_split

logger = logging.getLogger("aegis.ml.text")

VALID_MODELS = {"logistic", "svm"}


def preprocess_text(text: str) -> str:
    """Unicode-normalise, collapse whitespace, lowercase."""
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = text.lower()
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _build_pipeline(estimator: str, max_features: int, ngram_range: tuple):
    word_tfidf = TfidfVectorizer(
        analyzer="word",
        ngram_range=(1, 2),
        max_features=max_features,
        min_df=2,
        sublinear_tf=True,
    )
    char_tfidf = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=ngram_range,
        max_features=max_features,
        min_df=2,
        sublinear_tf=True,
    )
    vectorizer = FeatureUnion([("word", word_tfidf), ("char", char_tfidf)])

    if estimator == "svm":
        # LinearSVC does not produce probabilities; wrap with calibration so
        # inference can return a real confidence score.
        clf = CalibratedClassifierCV(
            LinearSVC(C=1.0, class_weight="balanced", max_iter=5000), cv=3
        )
    else:
        clf = LogisticRegression(
            C=1.0, class_weight="balanced", max_iter=2000, solver="liblinear"
        )

    return Pipeline([("tfidf", vectorizer), ("clf", clf)])


def train_text_classifier(
    records: list[tuple[str, str]],
    *,
    estimator: str = "logistic",
    max_features: int = 20000,
    test_size: float = 0.2,
    val_size: float = 0.1,
    random_state: int = 42,
) -> dict:
    """Train a real text classifier and return a result dict with the fitted
    pipeline, metrics and configuration.

    Raises ValueError if there are not enough samples or classes.
    """
    if estimator not in VALID_MODELS:
        raise ValueError(f"Unknown estimator '{estimator}'. Choose from {VALID_MODELS}.")

    records = dedupe(records)
    if len(records) < 10:
        raise ValueError("Need at least 10 deduplicated samples to train a text model.")

    labels = {label for _, label in records}
    if len(labels) < 2:
        raise ValueError("Need at least 2 distinct classes to train a text model.")

    X_train, X_val, X_test, y_train, y_val, y_test = stratified_split(
        records, test_size=test_size, val_size=val_size, random_state=random_state
    )

    logger.info(
        "Text training: train=%d val=%d test=%d classes=%s",
        len(X_train), len(X_val), len(X_test), sorted(set(y_train)),
    )

    ngram_range = (3, 5)
    pipeline = _build_pipeline(estimator, max_features, ngram_range)

    start = time.perf_counter()
    pipeline.fit([preprocess_text(x) for x in X_train], y_train)
    train_duration = time.perf_counter() - start

    # Validation metrics (used to decide if training is sane).
    y_val_pred = pipeline.predict([preprocess_text(x) for x in X_val])

    # Test metrics are the ones we persist.
    y_test_pred = pipeline.predict([preprocess_text(x) for x in X_test])
    y_score = None
    if hasattr(pipeline, "predict_proba"):
        probs = pipeline.predict_proba([preprocess_text(x) for x in X_test])
        classes = list(pipeline.classes_)
        # Score for the positive (malicious) class.
        pos_idx = None
        for idx, cls in enumerate(classes):
            if str(cls).upper() in {"PHISHING", "SCAM", "FRAUD", "MALICIOUS", "SUSPICIOUS"}:
                pos_idx = idx
                break
        if pos_idx is not None:
            y_score = probs[:, pos_idx]

    metrics = compute_metrics(y_test, y_test_pred, y_score=y_score)
    metrics["val_accuracy"] = float(np.mean(np.array(y_val_pred) == np.array(y_val)))

    config = {
        "estimator": estimator,
        "max_features": max_features,
        "ngram_range": list(ngram_range),
        "test_size": test_size,
        "val_size": val_size,
        "random_state": random_state,
        "train_size": len(X_train),
        "val_size_count": len(X_val),
        "test_size_count": len(X_test),
        "classes": sorted(set(y_train)),
    }

    return {
        "pipeline": pipeline,
        "metrics": metrics,
        "config": config,
        "duration_seconds": round(train_duration, 3),
        "feature_count": len(pipeline.named_steps["tfidf"].get_feature_names_out()),
    }
