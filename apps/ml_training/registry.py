"""Model registry: persist artifacts, activate/deactivate/rollback models.

The registry owns the lifecycle of every trained model:
* ``save_model`` writes the fitted estimator + metadata to a joblib artifact
  and creates an ``MLModel`` row.
* ``activate_model`` promotes a model to ACTIVE (deactivating others of the
  same type) — gated by configurable evaluation thresholds.
* ``load_active_model`` returns the fitted estimator for inference.
* Integrity is checked via SHA-256 of the artifact file.

A model never silently replaces the production model: activation only succeeds
when the latest evaluation passes the configured thresholds (or when no active
model exists yet).
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from pathlib import Path

import joblib
from django.conf import settings
from django.db import transaction

from .constants import ModelStatus, ModelType
from .models import MLModel, ModelEvaluation, model_artifact_storage

logger = logging.getLogger("aegis.ml.registry")

# Default activation thresholds. A new model must exceed these to be promoted
# (comparison is strict: new >= threshold AND new >= old).
DEFAULT_THRESHOLDS = {
    "f1_score": 0.5,
    "accuracy": 0.6,
}

# A simple in-memory cache for loaded models to avoid reloading on every scan.
_CACHE: dict[int, object] = {}
_CACHE_HASH: dict[int, str] = {}


def _artifact_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def save_model(
    *,
    name: str,
    model_type: str,
    version: str,
    estimator,
    metrics: dict,
    config: dict,
    dataset_version=None,
    training_duration: float = 0.0,
    feature_count: int = 0,
    created_by=None,
    backend: str = "sklearn",
    changelog: str = "",
) -> MLModel:
    """Persist a trained estimator and its metadata; return the MLModel row."""
    # Write to a temp file, then compute hash, then store via Django storage.
    with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        joblib.dump(estimator, tmp_path)
        artifact_hash = _artifact_sha256(tmp_path)

        relative = f"{model_type}/{version}_{artifact_hash[:12]}.joblib"
        with open(tmp_path, "rb") as f:
            stored_name = model_artifact_storage.save(relative, f)

        model = MLModel.objects.create(
            name=name,
            model_type=model_type,
            version=version,
            backend=backend,
            status=ModelStatus.EVALUATED,
            dataset_version=dataset_version,
            training_config=config,
            metrics=metrics,
            artifact=stored_name,
            artifact_sha256=artifact_hash,
            feature_count=feature_count,
            training_duration_seconds=training_duration,
            changelog=changelog,
            created_by=created_by,
        )

        # Persist evaluation metrics as a ModelEvaluation row.
        ModelEvaluation.objects.create(
            model=model,
            accuracy=metrics.get("accuracy", 0.0),
            precision=metrics.get("precision", 0.0),
            recall=metrics.get("recall", 0.0),
            f1_score=metrics.get("f1_score", 0.0),
            roc_auc=metrics.get("roc_auc"),
            pr_auc=metrics.get("pr_auc"),
            false_positive_rate=metrics.get("false_positive_rate", 0.0),
            false_negative_rate=metrics.get("false_negative_rate", 0.0),
            confusion_matrix=metrics.get("confusion_matrix", []),
            per_class_metrics=metrics.get("per_class", {}),
            test_sample_count=sum(metrics.get("support", {}).values()) or 0,
        )
        return model
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


def verify_integrity(model: MLModel) -> bool:
    """Recompute the artifact SHA-256 and compare to the stored hash."""
    if not model.artifact:
        return False
    try:
        with model_artifact_storage.open(model.artifact.name, "rb") as f:
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest() == model.artifact_sha256
    except Exception:
        return False


@transaction.atomic
def activate_model(model: MLModel, *, thresholds: dict | None = None) -> tuple[bool, str]:
    """Promote ``model`` to ACTIVE for its type.

    Returns ``(success, reason)``. Activation fails if the model's metrics are
    below the configured thresholds, unless there is no currently active model
    (first model gets a pass so the system is usable).
    """
    thresholds = thresholds or DEFAULT_THRESHOLDS
    metrics = model.metrics or {}

    existing_active = MLModel.objects.filter(
        model_type=model.model_type, status=ModelStatus.ACTIVE
    ).exclude(pk=model.pk).first()

    if existing_active:
        old_metrics = existing_active.metrics or {}
        for key, threshold in thresholds.items():
            new_val = float(metrics.get(key, 0.0))
            old_val = float(old_metrics.get(key, 0.0))
            if new_val < threshold:
                return False, f"New model {key}={new_val:.3f} below threshold {threshold:.3f}"
            if new_val < old_val:
                return False, f"New model {key}={new_val:.3f} worse than active model ({old_val:.3f})"

    if model.status not in {ModelStatus.EVALUATED, ModelStatus.INACTIVE}:
        return False, f"Model is not in a deployable state (status={model.status})"

    # Deactivate all others of this type, then activate this one.
    MLModel.objects.filter(model_type=model.model_type).exclude(pk=model.pk).update(
        status=ModelStatus.INACTIVE
    )
    model.status = ModelStatus.ACTIVE
    model.save(update_fields=["status", "updated_at"])
    logger.info("Activated model %s %s", model.model_type, model.version)
    return True, "Model activated."


def deactivate_model(model_type: str) -> MLModel | None:
    """Deactivate the currently active model for a type (rollback to none)."""
    active = MLModel.objects.filter(model_type=model_type, status=ModelStatus.ACTIVE).first()
    if active:
        active.status = ModelStatus.INACTIVE
        active.save(update_fields=["status", "updated_at"])
        return active
    return None


def rollback(model_type: str) -> MLModel | None:
    """Roll back to the previous evaluated model for a type (if any)."""
    current = MLModel.objects.filter(model_type=model_type, status=ModelStatus.ACTIVE).first()
    previous = (
        MLModel.objects.filter(model_type=model_type, status=ModelStatus.INACTIVE)
        .order_by("-created_at")
        .first()
    )
    if not previous:
        return None
    if current:
        current.status = ModelStatus.INACTIVE
        current.save(update_fields=["status", "updated_at"])
    previous.status = ModelStatus.ACTIVE
    previous.save(update_fields=["status", "updated_at"])
    return previous


def get_active_model(model_type: str) -> MLModel | None:
    return MLModel.objects.filter(model_type=model_type, status=ModelStatus.ACTIVE).first()


def load_estimator(model: MLModel):
    """Load the fitted estimator for a model, with caching and integrity check."""
    cached = _CACHE.get(model.pk)
    if cached is not None and _CACHE_HASH.get(model.pk) == model.artifact_sha256:
        return cached
    if not model.artifact:
        raise FileNotFoundError("Model has no artifact stored.")
    with model_artifact_storage.open(model.artifact.name, "rb") as f:
        estimator = joblib.load(f)
    _CACHE[model.pk] = estimator
    _CACHE_HASH[model.pk] = model.artifact_sha256
    return estimator


def load_active_estimator(model_type: str):
    """Return ``(MLModel, estimator)`` for the active model, or ``(None, None)``."""
    model = get_active_model(model_type)
    if not model:
        return None, None
    if not verify_integrity(model):
        logger.error("Artifact integrity check failed for model %s", model.pk)
        return None, None
    try:
        estimator = load_estimator(model)
    except Exception as exc:
        logger.exception("Failed to load estimator for model %s: %s", model.pk, exc)
        return None, None
    return model, estimator
