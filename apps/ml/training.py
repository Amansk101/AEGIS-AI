"""Real supervised training with scikit-learn.

The pipeline is deliberately conservative and leak-free:

* duplicates are removed *before* splitting (spec §16);
* for URL datasets the split is grouped by registrable domain so the same site
  never appears in both train and test;
* splits are stratified where possible;
* every reported metric comes from an actual held-out evaluation.

Nothing in this module fabricates numbers. If training cannot proceed (too few
samples, a single class, a missing dependency) it raises :class:`TrainingError`
with a precise explanation.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC

from .constants import (
    THREAT_LABELS,
    DatasetLabel,
    Modality,
    ModelType,
)
from .features import (
    FEATURE_NAMES_BY_MODALITY,
    ModalityFeatureExtractor,
    TextNormalizer,
    UpiFeatureExtractor,
    UrlFeatureExtractor,
)
from .models import Dataset

logger = logging.getLogger("aegis.ml.training")

MIN_SAMPLES_PER_CLASS = 2


class TrainingError(Exception):
    """Raised when training cannot proceed for a well-defined reason."""


@dataclass
class TrainingResult:
    pipeline: Any
    metrics: dict
    labels: list[str]
    feature_names: list[str]
    config: dict
    train_rows: int
    test_rows: int
    class_distribution: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Pipeline construction
# --------------------------------------------------------------------------- #
def default_hyperparameters(model_type: str) -> dict:
    if model_type == ModelType.TFIDF_LOGREG:
        return {"ngram_max": 2, "min_df": 1, "max_features": 30000, "C": 1.0}
    if model_type == ModelType.TFIDF_LINEAR_SVM:
        return {"ngram_max": 2, "min_df": 1, "max_features": 30000, "C": 1.0}
    if model_type == ModelType.MULTINOMIAL_NB:
        return {"ngram_max": 2, "min_df": 1, "max_features": 30000, "alpha": 1.0}
    if model_type == ModelType.RANDOM_FOREST:
        return {"n_estimators": 300, "max_depth": None, "min_samples_leaf": 1}
    if model_type == ModelType.GRADIENT_BOOSTING:
        return {"n_estimators": 200, "learning_rate": 0.1, "max_depth": 3}
    if model_type == ModelType.LOGREG_NUMERIC:
        return {"C": 1.0, "max_iter": 2000}
    return {}


def _classifier(model_type: str, hp: dict, seed: int):
    if model_type == ModelType.TFIDF_LOGREG:
        return LogisticRegression(
            C=float(hp.get("C", 1.0)),
            max_iter=2000,
            class_weight="balanced",
            random_state=seed,
        )
    if model_type == ModelType.TFIDF_LINEAR_SVM:
        return LinearSVC(
            C=float(hp.get("C", 1.0)),
            class_weight="balanced",
            random_state=seed,
        )
    if model_type == ModelType.MULTINOMIAL_NB:
        return MultinomialNB(alpha=float(hp.get("alpha", 1.0)))
    if model_type == ModelType.RANDOM_FOREST:
        return RandomForestClassifier(
            n_estimators=int(hp.get("n_estimators", 300)),
            max_depth=hp.get("max_depth"),
            min_samples_leaf=int(hp.get("min_samples_leaf", 1)),
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )
    if model_type == ModelType.GRADIENT_BOOSTING:
        return GradientBoostingClassifier(
            n_estimators=int(hp.get("n_estimators", 200)),
            learning_rate=float(hp.get("learning_rate", 0.1)),
            max_depth=int(hp.get("max_depth", 3)),
            random_state=seed,
        )
    if model_type == ModelType.LOGREG_NUMERIC:
        return LogisticRegression(
            C=float(hp.get("C", 1.0)),
            max_iter=int(hp.get("max_iter", 2000)),
            class_weight="balanced",
            random_state=seed,
        )
    raise TrainingError(f"Unsupported model type '{model_type}'.")


def build_pipeline(modality: str, model_type: str, hp: dict, seed: int) -> Pipeline:
    clf = _classifier(model_type, hp, seed)

    if modality == Modality.TEXT:
        vectorizer = TfidfVectorizer(
            ngram_range=(1, int(hp.get("ngram_max", 2))),
            min_df=int(hp.get("min_df", 1)),
            max_features=int(hp.get("max_features", 30000)),
            sublinear_tf=True,
        )
        return Pipeline([("normalize", TextNormalizer()), ("tfidf", vectorizer), ("clf", clf)])

    if modality == Modality.URL:
        steps = [("features", UrlFeatureExtractor())]
        if model_type == ModelType.LOGREG_NUMERIC:
            steps.append(("scale", StandardScaler()))
        steps.append(("clf", clf))
        return Pipeline(steps)

    if modality == Modality.UPI:
        steps = [("features", UpiFeatureExtractor())]
        if model_type == ModelType.LOGREG_NUMERIC:
            steps.append(("scale", StandardScaler()))
        steps.append(("clf", clf))
        return Pipeline(steps)

    if modality in FEATURE_NAMES_BY_MODALITY:
        steps = [
            (
                "features",
                ModalityFeatureExtractor(
                    modality=modality,
                    feature_names=FEATURE_NAMES_BY_MODALITY[modality],
                ),
            )
        ]
        if model_type == ModelType.LOGREG_NUMERIC:
            steps.append(("scale", StandardScaler()))
        steps.append(("clf", clf))
        return Pipeline(steps)

    raise TrainingError(
        f"Modality '{modality}' does not yet have a real training pipeline. "
        "It is registered and awaiting an appropriate labelled dataset and, for "
        "image/audio, an optional pretrained backbone."
    )


# --------------------------------------------------------------------------- #
# Dataset preparation
# --------------------------------------------------------------------------- #
def _load_examples(dataset: Dataset, modality: str) -> tuple[list[str], list[int], list[str]]:
    """Return ``(texts, labels, groups)`` for valid, non-duplicate records."""
    rows = (
        dataset.records.filter(is_valid=True, is_duplicate=False)
        .exclude(label=DatasetLabel.NEEDS_REVIEW)
        .values_list("content", "label")
    )
    texts: list[str] = []
    labels: list[int] = []
    groups: list[str] = []
    for content, label in rows:
        if not (content or "").strip():
            continue
        positive = label in THREAT_LABELS
        texts.append(content)
        labels.append(1 if positive else 0)
        groups.append(_group_key(modality, content))
    return texts, labels, groups


def _group_key(modality: str, content: str) -> str:
    if modality == Modality.URL:
        from apps.scanner.detectors.url import normalise_url, registrable_domain
        from urllib.parse import urlsplit

        raw = normalise_url(content)
        host = urlsplit(raw).hostname or ""
        return (registrable_domain(host) or host or "unknown").lower()
    if modality == Modality.UPI:
        return content.split("||", 1)[0].strip().lower()
    return content.strip().lower()[:80]


# --------------------------------------------------------------------------- #
# Scoring helpers
# --------------------------------------------------------------------------- #
def positive_scores(pipeline: Pipeline, texts: list[str]) -> np.ndarray:
    """Return an uncalibrated positive-class score in [0, 1] for each input."""
    X = np.asarray(texts, dtype=object)
    if hasattr(pipeline, "predict_proba"):
        proba = pipeline.predict_proba(X)
        classes = list(getattr(pipeline, "classes_", []))
        if 1 in classes:
            return proba[:, classes.index(1)]
        return proba[:, -1]
    # LinearSVC and friends: squash the decision function into [0, 1].
    decision = pipeline.decision_function(X)
    return 1.0 / (1.0 + np.exp(-np.asarray(decision, dtype=float)))


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #
def train(
    dataset: Dataset,
    *,
    modality: str,
    model_type: str,
    hyperparameters: dict | None = None,
    test_size: float = 0.2,
    validation_size: float = 0.0,
    seed: int = 42,
    progress_cb=None,
) -> TrainingResult:
    """Train and evaluate a model. Raises :class:`TrainingError` on any blocker."""
    hp = {**default_hyperparameters(model_type), **(hyperparameters or {})}

    def note(message: str) -> None:
        logger.info(message)
        if progress_cb:
            progress_cb(message)

    note(f"Loading dataset '{dataset.name} {dataset.version}' for {modality}.")
    texts, labels, groups = _load_examples(dataset, modality)
    if len(texts) < 4:
        raise TrainingError(
            f"Only {len(texts)} usable records were found. At least 4 valid, non-duplicate, "
            "labelled records are required to train."
        )

    positives = sum(labels)
    negatives = len(labels) - positives
    if positives < MIN_SAMPLES_PER_CLASS or negatives < MIN_SAMPLES_PER_CLASS:
        raise TrainingError(
            f"Both classes must contain at least {MIN_SAMPLES_PER_CLASS} samples "
            f"(found {positives} threat / {negatives} benign)."
        )

    note(f"{len(texts)} unique records: {positives} threat, {negatives} benign.")

    pipeline_probe = build_pipeline(modality, model_type, hp, seed)

    # --- Split (group-aware for URLs) -------------------------------- #
    if modality == Modality.URL:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_idx, test_idx = next(splitter.split(texts, labels, groups))
    else:
        train_idx, test_idx = train_test_split(
            np.arange(len(texts)),
            test_size=test_size,
            random_state=seed,
            stratify=labels if min(positives, negatives) >= 2 else None,
        )

    X_train = [texts[i] for i in train_idx]
    y_train = [labels[i] for i in train_idx]
    X_test = [texts[i] for i in test_idx]
    y_test = [labels[i] for i in test_idx]

    if len(set(y_train)) < 2:
        raise TrainingError("The training split contains only one class; add more labelled data.")

    note(f"Training on {len(X_train)} samples, evaluating on {len(X_test)} held-out samples.")
    pipeline_probe.fit(X_train, y_train)

    metrics = evaluate(pipeline_probe, X_test, y_test, X_train, y_train)
    metrics["dataset_class_distribution"] = {
        "benign": int(negatives),
        "threat": int(positives),
    }

    feature_names: list[str] = []
    try:
        feature_names = list(pipeline_probe.named_steps["features"].get_feature_names_out())
    except (KeyError, Exception):  # noqa: BLE001 - feature names are optional metadata
        feature_names = []

    metrics["top_features"] = _top_features(pipeline_probe, feature_names)

    return TrainingResult(
        pipeline=pipeline_probe,
        metrics=metrics,
        labels=["benign", "threat"],
        feature_names=feature_names,
        config={
            "modality": modality,
            "model_type": model_type,
            "hyperparameters": hp,
            "test_size": test_size,
            "validation_size": validation_size,
            "seed": seed,
            "group_split": modality == Modality.URL,
            "demo_dataset": bool(dataset.is_demo),
        },
        train_rows=len(X_train),
        test_rows=len(X_test),
        class_distribution={"threat": positives, "benign": negatives},
    )


def evaluate(pipeline: Pipeline, X_test, y_test, X_train=None, y_train=None) -> dict:
    """Compute the full metric set on a held-out set (spec §10)."""
    y_pred = list(pipeline.predict(np.asarray(X_test, dtype=object)))
    scores = positive_scores(pipeline, list(X_test))

    metrics: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
    }

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    metrics["confusion_matrix"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    metrics["false_positive_rate"] = round(float(fp / (fp + tn)), 4) if (fp + tn) else 0.0
    metrics["false_negative_rate"] = round(float(fn / (fn + tp)), 4) if (fn + tp) else 0.0

    # ROC-AUC / PR-AUC only when the held-out set contains both classes.
    if len(set(y_test)) == 2:
        metrics["roc_auc"] = round(float(roc_auc_score(y_test, scores)), 4)
        metrics["pr_auc"] = round(float(average_precision_score(y_test, scores)), 4)
    else:
        metrics["roc_auc"] = None
        metrics["pr_auc"] = None

    metrics["per_class"] = {
        "benign": _per_class(y_test, y_pred, 0),
        "threat": _per_class(y_test, y_pred, 1),
    }
    # Training-set accuracy gives context for overfitting checks.
    if X_train is not None and y_train is not None and len(X_train):
        metrics["train_accuracy"] = round(float(accuracy_score(y_train, pipeline.predict(np.asarray(X_train, dtype=object)))), 4)
    metrics["support"] = {
        "test": len(y_test),
        "test_threat": int(sum(y_test)),
        "test_benign": int(len(y_test) - sum(y_test)),
    }
    return metrics


def _per_class(y_true, y_pred, cls: int) -> dict:
    precision = precision_score(y_true, y_pred, pos_label=cls, zero_division=0)
    recall = recall_score(y_true, y_pred, pos_label=cls, zero_division=0)
    f1 = f1_score(y_true, y_pred, pos_label=cls, zero_division=0)
    return {
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "support": int(sum(1 for y in y_true if y == cls)),
    }


def _top_features(pipeline: Pipeline, feature_names: list[str]) -> list[dict]:
    """Extract the most influential features for explainability (best effort)."""
    clf = pipeline.named_steps.get("clf")
    if clf is None:
        return []
    try:
        if hasattr(clf, "feature_importances_"):
            importances = list(clf.feature_importances_)
            pairs = sorted(zip(feature_names, importances), key=lambda p: p[1], reverse=True)
            return [{"feature": name, "importance": round(float(value), 4)} for name, value in pairs[:15]]
        if hasattr(clf, "coef_"):
            coefficients = np.ravel(clf.coef_)
            if len(coefficients) == len(feature_names):
                pairs = sorted(zip(feature_names, coefficients), key=lambda p: abs(p[1]), reverse=True)
                return [{"feature": name, "importance": round(float(value), 4)} for name, value in pairs[:15]]
    except Exception:  # noqa: BLE001 - explainability is best-effort metadata
        return []
    return []
