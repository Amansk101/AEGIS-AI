"""High-level orchestration for the ML subsystem.

Everything a view or management command needs to do — create and import a
dataset, run a training job, activate or roll back a model — is funnelled
through this module so that audit logging, status bookkeeping and error
handling stay consistent.
"""

from __future__ import annotations

import hashlib
import logging

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit.models import AuditAction
from apps.audit.services import log_action

from . import registry
from .constants import (
    DEFAULT_MODEL_TYPE,
    IMPLEMENTED_MODALITIES,
    MODEL_TYPES_BY_MODALITY,
    DatasetStatus,
    Modality,
    ModelStatus,
    TrainingStatus,
)
from .datasets import import_dataset
from .models import Dataset, MLModel, TrainingJob
from .training import TrainingError, train

logger = logging.getLogger("aegis.ml.services")

MAX_UPLOAD_BYTES = int(getattr(settings, "ML_MAX_DATASET_BYTES", 50 * 1024 * 1024))


class DatasetServiceError(Exception):
    """Raised when a dataset upload is rejected before import."""


# --------------------------------------------------------------------------- #
# Datasets
# --------------------------------------------------------------------------- #
def create_dataset(
    *,
    name: str,
    modality: str,
    upload,
    version: str = "v1",
    description: str = "",
    source: str = "",
    license: str = "",
    collection_date=None,
    labeling_method: str = "",
    intended_use: str = "",
    known_limitations: str = "",
    text_column: str = "",
    label_column: str = "",
    default_label: str = "",
    created_by=None,
) -> Dataset:
    """Validate, persist and import a newly uploaded dataset."""
    if modality not in Modality.values:
        raise DatasetServiceError(f"Unknown modality '{modality}'.")

    filename = (getattr(upload, "name", "") or "").strip()
    size = int(getattr(upload, "size", 0) or 0)
    if size <= 0:
        raise DatasetServiceError("The uploaded file is empty.")
    if size > MAX_UPLOAD_BYTES:
        raise DatasetServiceError(
            f"The dataset is {size / (1024 * 1024):.1f} MB which exceeds the "
            f"{MAX_UPLOAD_BYTES / (1024 * 1024):.0f} MB limit."
        )

    digest = hashlib.sha256()
    for chunk in upload.chunks():
        digest.update(chunk)
    upload.seek(0)

    dataset = Dataset.objects.create(
        name=name.strip()[:160],
        version=version.strip()[:40] or "v1",
        modality=modality,
        description=description,
        source=source[:240],
        license=license[:160],
        collection_date=collection_date,
        labeling_method=labeling_method[:240],
        intended_use=intended_use[:240],
        known_limitations=known_limitations,
        original_filename=filename[:255],
        size_bytes=size,
        sha256=digest.hexdigest(),
        status=DatasetStatus.DRAFT,
        created_by=created_by,
    )
    dataset.upload.save(filename, upload, save=True)

    log_action(
        AuditAction.ML_DATASET_UPLOADED,
        actor=created_by,
        target_type="Dataset",
        target_id=str(dataset.pk),
        description=f"Uploaded dataset {dataset.name} {dataset.version} ({modality})",
        metadata={"modality": modality, "size_bytes": size, "sha256": dataset.sha256},
    )

    import_and_record(
        dataset,
        text_column=text_column,
        label_column=label_column,
        default_label=default_label,
        actor=created_by,
    )
    return dataset


def import_and_record(dataset: Dataset, *, text_column="", label_column="", default_label="", actor=None) -> Dataset:
    """Run the import pipeline and audit the outcome."""
    dataset = import_dataset(
        dataset,
        text_column=text_column,
        label_column=label_column,
        default_label=default_label,
    )
    log_action(
        AuditAction.ML_DATASET_IMPORTED,
        actor=actor,
        target_type="Dataset",
        target_id=str(dataset.pk),
        description=f"Imported dataset {dataset.name} {dataset.version}: {dataset.status}",
        metadata={"status": dataset.status, "stats": dataset.stats},
    )
    return dataset


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #
def run_training(
    *,
    dataset: Dataset,
    model_type: str = "",
    hyperparameters: dict | None = None,
    test_size: float = 0.2,
    seed: int = 42,
    model_name: str = "",
    version: str = "",
    changelog: str = "",
    auto_activate: bool = False,
    actor=None,
) -> TrainingJob:
    """Execute a real training run and record it as a :class:`TrainingJob`."""
    modality = dataset.modality
    model_type = model_type or DEFAULT_MODEL_TYPE.get(modality, "")
    if modality not in IMPLEMENTED_MODALITIES:
        raise TrainingError(
            f"The '{modality}' modality does not yet have a real training pipeline implemented."
        )
    if not model_type or model_type not in MODEL_TYPES_BY_MODALITY.get(modality, set()):
        raise TrainingError(f"Model type '{model_type}' does not apply to the {modality} modality.")

    job = TrainingJob.objects.create(
        modality=modality,
        model_type=model_type,
        dataset=dataset,
        status=TrainingStatus.QUEUED,
        hyperparameters=hyperparameters or {},
        arguments={
            "test_size": test_size,
            "seed": seed,
            "model_name": model_name,
            "version": version,
            "auto_activate": auto_activate,
        },
        executed_by=actor,
    )
    log_action(
        AuditAction.ML_TRAINING_STARTED,
        actor=actor,
        target_type="TrainingJob",
        target_id=str(job.pk),
        description=f"Training started: {modality} / {model_type} on {dataset.name} {dataset.version}",
        metadata={"modality": modality, "model_type": model_type, "dataset_id": dataset.pk},
    )

    job.status = TrainingStatus.RUNNING
    job.progress = 5
    job.started_at = timezone.now()
    job.save(update_fields=["status", "progress", "started_at"])

    def progress(message: str) -> None:
        job.append_log(message)

    try:
        result = train(
            dataset,
            modality=modality,
            model_type=model_type,
            hyperparameters=hyperparameters,
            test_size=test_size,
            seed=seed,
            progress_cb=progress,
        )
    except TrainingError as exc:
        job.error = str(exc)
        registry.mark_job(job, TrainingStatus.FAILED, error=str(exc))
        log_action(
            AuditAction.ML_TRAINING_FAILED,
            actor=actor,
            target_type="TrainingJob",
            target_id=str(job.pk),
            description=f"Training failed: {exc}",
            metadata={"modality": modality, "model_type": model_type},
        )
        return job

    model = registry.register_model(
        result=result,
        dataset=dataset,
        modality=modality,
        model_type=model_type,
        name=model_name,
        version=version,
        created_by=actor,
        changelog=changelog or f"Trained on {dataset.name} {dataset.version}.",
    )
    job.model = model
    job.progress = 100
    job.append_log(f"Model {model.name} {model.version} registered (sha256 {model.artifact_sha256[:12]}…).")
    registry.mark_job(job, TrainingStatus.COMPLETED, progress=100)

    log_action(
        AuditAction.ML_TRAINING_COMPLETED,
        actor=actor,
        target_type="TrainingJob",
        target_id=str(job.pk),
        description=f"Training completed: {model.name} {model.version}",
        metadata={
            "modality": modality,
            "model_type": model_type,
            "accuracy": model.metrics.get("accuracy"),
            "f1": model.metrics.get("f1"),
        },
    )

    if auto_activate:
        try:
            activate_model(model, actor=actor)
        except registry.RegistryError as exc:
            job.append_log(f"Auto-activation skipped: {exc}")

    return job


# --------------------------------------------------------------------------- #
# Deployment helpers
# --------------------------------------------------------------------------- #
def activate_model(model: MLModel, *, actor=None, force=False) -> MLModel:
    return registry.activate_model(model, actor=actor, force=force)


def deactivate_model(model: MLModel, *, actor=None) -> MLModel:
    return registry.deactivate_model(model, actor=actor)


def rollback_model(modality: str, *, actor=None) -> MLModel:
    return registry.rollback_model(modality, actor=actor)


# --------------------------------------------------------------------------- #
# Dashboard aggregates
# --------------------------------------------------------------------------- #
def training_overview() -> dict:
    from django.db.models import Count

    job_counts = {
        row["status"]: row["count"]
        for row in TrainingJob.objects.values("status").annotate(count=Count("id"))
    }
    model_counts = {
        row["status"]: row["count"]
        for row in MLModel.objects.values("status").annotate(count=Count("id"))
    }
    active_models = list(MLModel.objects.filter(status=ModelStatus.ACTIVE))
    return {
        "dataset_count": Dataset.objects.filter(is_archived=False).count(),
        "ready_datasets": Dataset.objects.filter(status=DatasetStatus.READY).count(),
        "job_counts": job_counts,
        "model_counts": model_counts,
        "active_models": active_models,
        "recent_jobs": list(TrainingJob.objects.select_related("dataset", "model")[:10]),
        "implemented_modalities": sorted(IMPLEMENTED_MODALITIES),
    }


def modality_status() -> list[dict]:
    """Which modalities have an active, loadable model — for the scanner UI."""
    from .inference import active_summary

    return active_summary()
