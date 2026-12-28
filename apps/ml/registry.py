"""Model registry: artifact persistence, integrity checks and deployment.

Trained pipelines are never written into the public web root. They live under
``settings.ML_ARTIFACT_DIR`` (outside ``MEDIA_ROOT``), are addressed by a path
relative to that directory, and are integrity-checked with a SHA-256 digest
before they are ever loaded for inference (spec §11, §13).

The registry also owns *deployment*: promoting a candidate to ``ACTIVE`` is
gated on real evaluation thresholds, only one model per modality can be active
at a time, and a previous active model can be rolled back to.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from pathlib import Path

import joblib
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit.models import AuditAction
from apps.audit.services import log_action

from .constants import (
    DEFAULT_ACTIVATION_THRESHOLDS,
    THREAT_LABELS,
    DatasetLabel,
    DatasetStatus,
    Modality,
    ModelStatus,
    TrainingStatus,
)
from .models import MLModel, TrainingJob

logger = logging.getLogger("aegis.ml.registry")

_load_lock = threading.Lock()
_pipeline_cache: dict[str, tuple[object, str]] = {}


class RegistryError(Exception):
    """Raised when a model artifact cannot be written, verified or loaded."""


# --------------------------------------------------------------------------- #
# Artifact paths & integrity
# --------------------------------------------------------------------------- #
def artifact_root() -> Path:
    root = Path(getattr(settings, "ML_ARTIFACT_DIR", Path(settings.BASE_DIR) / "ml_artifacts"))
    root.mkdir(parents=True, exist_ok=True)
    return root


def artifact_full_path(model: MLModel) -> Path:
    if not model.artifact_path:
        raise RegistryError(f"Model '{model}' has no recorded artifact path.")
    return artifact_root() / model.artifact_path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def save_artifact(model: MLModel, pipeline) -> MLModel:
    """Serialise ``pipeline`` to disk and record its size and checksum."""
    relative = Path("models") / model.modality.lower() / f"{model.name}_{model.version}.joblib"
    full = artifact_root() / relative
    full.parent.mkdir(parents=True, exist_ok=True)

    tmp = full.with_suffix(".joblib.tmp")
    joblib.dump(pipeline, tmp)
    tmp.replace(full)

    model.artifact_path = str(relative).replace("\\", "/")
    model.artifact_size = full.stat().st_size
    model.artifact_sha256 = _sha256_file(full)
    model.save(update_fields=["artifact_path", "artifact_size", "artifact_sha256"])
    logger.info("Saved artifact for %s at %s", model, model.artifact_path)
    return model


def verify_artifact(model: MLModel) -> bool:
    """Return ``True`` when the on-disk artifact matches the recorded digest."""
    try:
        full = artifact_full_path(model)
    except RegistryError:
        return False
    if not full.exists():
        return False
    if not model.artifact_sha256:
        return True
    return _sha256_file(full) == model.artifact_sha256


def artifact_available(model: MLModel) -> bool:
    """Cheap existence + integrity check without loading the pipeline."""
    return verify_artifact(model)


# --------------------------------------------------------------------------- #
# Loading (with an integrity-checked cache)
# --------------------------------------------------------------------------- #
def load_pipeline(model: MLModel):
    """Load and cache a model pipeline, verifying integrity first."""
    key = f"{model.pk}:{model.artifact_sha256}"
    with _load_lock:
        cached = _pipeline_cache.get(key)
        if cached is not None:
            return cached[0]

    if not verify_artifact(model):
        raise RegistryError(
            f"The artifact for {model.name} {model.version} is missing or failed its integrity "
            "check. Re-train or re-import the model before using it."
        )

    try:
        pipeline = joblib.load(artifact_full_path(model))
    except Exception as exc:  # noqa: BLE001 - surface a precise registry error
        raise RegistryError(f"Could not load the artifact for {model}: {exc}") from exc

    with _load_lock:
        _pipeline_cache[key] = (pipeline, model.artifact_sha256)
    return pipeline


def clear_cache() -> None:
    with _load_lock:
        _pipeline_cache.clear()


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
def next_version(modality: str, name: str) -> str:
    """Return the next ``vN`` version string for a model name."""
    existing = MLModel.objects.filter(modality=modality, name=name).values_list("version", flat=True)
    highest = 0
    for version in existing:
        token = str(version).lstrip("vV")
        if token.isdigit():
            highest = max(highest, int(token))
    return f"v{highest + 1}"


@transaction.atomic
def register_model(
    *,
    result,
    dataset,
    modality: str,
    model_type: str,
    name: str = "",
    version: str = "",
    created_by=None,
    changelog: str = "",
) -> MLModel:
    """Persist a :class:`~apps.ml.training.TrainingResult` as a registry entry."""
    name = name or f"{modality.lower()}-{model_type.lower()}"
    version = version or next_version(modality, name)

    model = MLModel.objects.create(
        name=name,
        modality=modality,
        model_type=model_type,
        version=version,
        status=ModelStatus.CANDIDATE,
        dataset=dataset,
        dataset_version=f"{dataset.name} {dataset.version}" if dataset else "",
        labels=list(result.labels),
        feature_names=list(result.feature_names),
        training_config=dict(result.config),
        metrics=dict(result.metrics),
        training_rows=int(result.train_rows),
        test_rows=int(result.test_rows),
        trained_at=timezone.now(),
        changelog=changelog,
        created_by=created_by,
    )
    save_artifact(model, result.pipeline)
    return model


# --------------------------------------------------------------------------- #
# Activation thresholds & deployment
# --------------------------------------------------------------------------- #
def activation_thresholds() -> dict:
    configured = dict(getattr(settings, "ML_ACTIVATION_THRESHOLDS", {}) or {})
    return {**DEFAULT_ACTIVATION_THRESHOLDS, **configured}


def activation_quality_blocks(model: MLModel) -> list[str]:
    """Return non-bypassable data, provenance, and evaluation-support blocks."""
    thresholds = activation_thresholds()
    blocks: list[str] = []
    dataset = model.dataset

    if not artifact_available(model):
        blocks.append("The model artifact is missing or failed its integrity check.")
    if dataset is None:
        blocks.append("The model has no recorded source dataset.")
        return blocks
    if dataset.is_demo:
        blocks.append("Demo/smoke-test datasets can never back a production model.")
    if dataset.is_archived or dataset.status != DatasetStatus.READY:
        blocks.append("The source dataset is archived or is no longer READY.")
    for field, label in (
        ("source", "source"),
        ("license", "license"),
        ("labeling_method", "labeling method"),
        ("intended_use", "intended use"),
    ):
        if not getattr(dataset, field, "").strip():
            blocks.append(f"The dataset is missing provenance: {label}.")

    distribution = (dataset.stats or {}).get("class_distribution", {})
    benign = int(distribution.get(DatasetLabel.BENIGN, 0) or 0)
    threat = sum(int(distribution.get(label, 0) or 0) for label in THREAT_LABELS)
    min_class_rows = int(thresholds["min_dataset_samples_per_class"])
    if benign < min_class_rows or threat < min_class_rows:
        blocks.append(
            f"The dataset needs at least {min_class_rows} unique samples in each class "
            f"(found {benign} benign / {threat} threat)."
        )

    min_training_rows = int(thresholds["min_training_rows"])
    if model.training_rows < min_training_rows:
        blocks.append(
            f"The training split needs at least {min_training_rows} records "
            f"(found {model.training_rows})."
        )

    metrics = model.metrics or {}
    support = metrics.get("support") or {}
    min_test_rows = int(thresholds["min_test_rows"])
    test_rows = int(support.get("test", model.test_rows) or 0)
    if test_rows < min_test_rows:
        blocks.append(
            f"The independent test split needs at least {min_test_rows} records "
            f"(found {test_rows})."
        )

    min_class_test = int(thresholds["min_test_samples_per_class"])
    test_benign = int(support.get("test_benign", 0) or 0)
    test_threat = int(support.get("test_threat", 0) or 0)
    if test_benign < min_class_test or test_threat < min_class_test:
        blocks.append(
            f"The held-out test split needs at least {min_class_test} examples per class "
            f"(found {test_benign} benign / {test_threat} threat)."
        )
    return blocks


def activation_blocks(model: MLModel) -> list[str]:
    """Return the list of thresholds the model currently fails (empty = pass)."""
    thresholds = activation_thresholds()
    metrics = model.metrics or {}
    blocks: list[str] = activation_quality_blocks(model)

    def value(key):
        raw = metrics.get(key)
        return None if raw is None else float(raw)

    precision = value("precision")
    recall = value("recall")
    f1 = value("f1")
    fpr = value("false_positive_rate")

    if precision is None or precision < thresholds["min_precision"]:
        blocks.append(
            f"Precision {precision if precision is not None else 'n/a'} is below the required "
            f"{thresholds['min_precision']:.2f}."
        )
    if recall is None or recall < thresholds["min_recall"]:
        blocks.append(
            f"Recall {recall if recall is not None else 'n/a'} is below the required "
            f"{thresholds['min_recall']:.2f}."
        )
    if f1 is None or f1 < thresholds["min_f1"]:
        blocks.append(
            f"F1 {f1 if f1 is not None else 'n/a'} is below the required {thresholds['min_f1']:.2f}."
        )
    if fpr is not None and fpr > thresholds["max_false_positive_rate"]:
        blocks.append(
            f"False-positive rate {fpr} exceeds the allowed "
            f"{thresholds['max_false_positive_rate']:.2f}."
        )
    return blocks


def can_activate(model: MLModel) -> bool:
    return not activation_blocks(model)


def active_model(modality: str) -> MLModel | None:
    return MLModel.objects.filter(modality=modality, status=ModelStatus.ACTIVE).first()


@transaction.atomic
def activate_model(model: MLModel, *, actor=None, force: bool = False) -> MLModel:
    """Promote ``model`` to production, demoting the current active model."""
    blocks = activation_blocks(model)
    quality_blocks = activation_quality_blocks(model)
    if quality_blocks:
        raise RegistryError(
            "Model does not meet non-bypassable production quality requirements: "
            + "; ".join(quality_blocks)
        )
    if blocks and not force:
        raise RegistryError("Model does not meet activation thresholds: " + "; ".join(blocks))

    previous = active_model(model.modality)
    if previous and previous.pk != model.pk:
        previous.status = ModelStatus.RETIRED
        previous.save(update_fields=["status"])

    model.status = ModelStatus.ACTIVE
    model.save(update_fields=["status"])

    log_action(
        AuditAction.MODEL_ACTIVATED,
        actor=actor,
        target_type="MLModel",
        target_id=str(model.pk),
        description=f"Activated {model.name} {model.version} for {model.get_modality_display()}",
        metadata={
            "modality": model.modality,
            "model_type": model.model_type,
            "version": model.version,
            "forced": bool(blocks and force),
            "previous_model_id": getattr(previous, "pk", None),
            "metrics": {
                key: model.metrics.get(key)
                for key in ("accuracy", "precision", "recall", "f1", "false_positive_rate")
            },
        },
    )
    return model


@transaction.atomic
def deactivate_model(model: MLModel, *, actor=None) -> MLModel:
    """Retire a model without promoting a replacement."""
    model.status = ModelStatus.RETIRED
    model.save(update_fields=["status"])
    log_action(
        AuditAction.MODEL_DEACTIVATED,
        actor=actor,
        target_type="MLModel",
        target_id=str(model.pk),
        description=f"Deactivated {model.name} {model.version}",
        metadata={"modality": model.modality, "version": model.version},
    )
    return model


def rollback_target(modality: str) -> MLModel | None:
    """The newest non-active model that still meets production requirements."""
    candidates = (
        MLModel.objects.filter(modality=modality)
        .exclude(status__in=[ModelStatus.FAILED, ModelStatus.ACTIVE])
        .order_by("-trained_at", "-created_at")
    )
    return next((model for model in candidates if not activation_blocks(model)), None)


@transaction.atomic
def rollback_model(modality: str, *, actor=None) -> MLModel:
    candidate = rollback_target(modality)
    if candidate is None:
        raise RegistryError(f"No production-ready previous model is available for {modality}.")

    current = active_model(modality)
    if current:
        current.status = ModelStatus.RETIRED
        current.save(update_fields=["status"])

    candidate.status = ModelStatus.ACTIVE
    candidate.save(update_fields=["status"])
    log_action(
        AuditAction.MODEL_ROLLED_BACK,
        actor=actor,
        target_type="MLModel",
        target_id=str(candidate.pk),
        description=f"Rolled back {modality} to {candidate.name} {candidate.version}",
        metadata={"modality": modality, "version": candidate.version},
    )
    return candidate


# --------------------------------------------------------------------------- #
# Training job bookkeeping
# --------------------------------------------------------------------------- #
def mark_job(job: TrainingJob, status: str, *, error: str = "", progress: int | None = None) -> TrainingJob:
    job.status = status
    if progress is not None:
        job.progress = max(0, min(100, int(progress)))
    if error:
        job.error = error
    if status in {TrainingStatus.COMPLETED, TrainingStatus.FAILED, TrainingStatus.CANCELLED}:
        job.finished_at = timezone.now()
        if job.started_at:
            job.duration_seconds = (job.finished_at - job.started_at).total_seconds()
    job.save()
    return job
