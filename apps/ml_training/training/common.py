"""Shared helpers for the training pipelines.

These helpers are dependency-light and wrap scikit-learn so the pipelines stay
readable. Every metric here is computed from a real held-out test set.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Iterable

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    average_precision_score,
)
from sklearn.model_selection import train_test_split


# Labels that count as "positive" (malicious) for binary ROC/PR computation.
POSITIVE_LABELS = {"PHISHING", "SCAM", "FRAUD", "MALICIOUS", "SUSPICIOUS"}


def dedupe(records: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Exact-hash deduplication on the payload, keeping first occurrence."""
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for payload, label in records:
        key = hashlib.sha256((payload or "").encode("utf-8", "ignore")).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        out.append((payload, label))
    return out


def stratified_split(
    records: list[tuple[str, str]],
    *,
    test_size: float = 0.2,
    val_size: float = 0.1,
    random_state: int = 42,
):
    """Stratified train/val/test split. Returns (X_train, X_val, X_test, y_train, y_val, y_test)."""
    X = [payload for payload, _ in records]
    y = [label for _, label in records]
    # First split off test.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    # Then split validation from the remaining training portion.
    relative_val = val_size / (1 - test_size) if (1 - test_size) > 0 else 0.0
    X_train, X_val, y_train, y_val = train_test_split(
        X_train, y_train, test_size=relative_val, random_state=random_state, stratify=y_train
    )
    return X_train, X_val, X_test, y_train, y_val, y_test


def binarise(labels: Iterable[str]) -> list[int]:
    """Map labels to 1 (malicious) / 0 (benign)."""
    return [1 if str(lbl).upper() in POSITIVE_LABELS else 0 for lbl in labels]


def safe_roc_auc(y_true_bin: list[int], y_score) -> float | None:
    """ROC-AUC only defined when both classes are present."""
    if len(set(y_true_bin)) < 2:
        return None
    try:
        return float(roc_auc_score(y_true_bin, y_score))
    except ValueError:
        return None


def safe_pr_auc(y_true_bin: list[int], y_score) -> float | None:
    if len(set(y_true_bin)) < 2:
        return None
    try:
        return float(average_precision_score(y_true_bin, y_score))
    except ValueError:
        return None


def compute_metrics(y_true, y_pred, y_score=None, *, positive_labels=None) -> dict:
    """Compute a full metric suite from real predictions.

    ``y_score`` is the model's probability/score for the positive class and is
    used only for ROC-AUC / PR-AUC; those are null when unavailable.
    """
    pos = positive_labels or POSITIVE_LABELS
    labels = sorted(set(y_true) | set(y_pred))

    accuracy = float(accuracy_score(y_true, y_pred))
    precision = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    recall = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    report = classification_report(
        y_true, y_pred, output_dict=True, zero_division=0, labels=labels
    )
    per_class = {
        lbl: {
            "precision": round(float(report[lbl]["precision"]), 4),
            "recall": round(float(report[lbl]["recall"]), 4),
            "f1": round(float(report[lbl]["f1-score"]), 4),
            "support": int(report[lbl]["support"]),
        }
        for lbl in labels
    }

    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()

    # Binary metrics (FPR/FNR + ROC/PR AUC) treat all malicious labels as positive.
    y_true_bin = binarise(y_true)
    y_pred_bin = binarise(y_pred)

    tp = sum(1 for t, p in zip(y_true_bin, y_pred_bin) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true_bin, y_pred_bin) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true_bin, y_pred_bin) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true_bin, y_pred_bin) if t == 1 and p == 0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    roc_auc = None
    pr_auc = None
    if y_score is not None:
        roc_auc = safe_roc_auc(y_true_bin, y_score)
        pr_auc = safe_pr_auc(y_true_bin, y_score)

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": cm,
        "confusion_labels": labels,
        "per_class": per_class,
        "support": dict(Counter(y_true)),
    }
