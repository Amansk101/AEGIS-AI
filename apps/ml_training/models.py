"""Database models for the ML training subsystem.

Design principles:
* Dataset provenance, license and validation errors are stored permanently.
* A ``DatasetVersion`` is an immutable snapshot used by a training run so that
  results are reproducible.
* ``MLModel`` records every trained artifact. Only one model per type may be
  ``ACTIVE`` at a time; a new model only becomes active after evaluation
  thresholds pass (enforced by the registry service, not the DB).
* Raw sample rows are stored in ``DatasetRecord`` so the dataset manager can
  show statistics and the training pipeline can load directly from the DB
  without re-parsing uploaded files.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

from django.conf import settings
from django.core.files.storage import FileSystemStorage
from django.db import models
from django.utils import timezone

from .constants import (
    DataLabel,
    DatasetStatus,
    ModelBackend,
    ModelStatus,
    ModelType,
    Modality,
    TrainingJobStatus,
)


# Model artifacts are stored separately from user uploads and never served.
_artifacts_root = Path(getattr(settings, "ML_MODEL_ARTIFACT_ROOT", None) or
                       (Path(settings.BASE_DIR) / "model_artifacts"))
_artifacts_root.mkdir(parents=True, exist_ok=True)
model_artifact_storage = FileSystemStorage(location=str(_artifacts_root), base_url=None)


def _artifact_upload_to(instance: "MLModel", filename: str) -> str:
    ext = os.path.splitext(filename or "")[1].lower() or ".joblib"
    return f"{instance.model_type}/{instance.version}_{uuid.uuid4().hex}{ext}"


class Dataset(models.Model):
    name = models.CharField(max_length=200)
    modality = models.CharField(max_length=16, choices=Modality.choices, db_index=True)
    description = models.TextField(blank=True)
    source = models.CharField(max_length=200, blank=True, help_text="Original dataset source / URL.")
    license = models.CharField(max_length=200, blank=True)
    labeling_method = models.CharField(max_length=120, blank=True)
    collection_date = models.DateField(null=True, blank=True)
    known_limitations = models.TextField(blank=True)
    intended_use = models.CharField(max_length=200, blank=True)

    status = models.CharField(max_length=16, choices=DatasetStatus.choices, default=DatasetStatus.UPLOADED, db_index=True)
    # Aggregate statistics computed at validation time.
    record_count = models.PositiveIntegerField(default=0)
    valid_count = models.PositiveIntegerField(default=0)
    invalid_count = models.PositiveIntegerField(default=0)
    duplicate_count = models.PositiveIntegerField(default=0)
    missing_value_count = models.PositiveIntegerField(default=0)
    class_distribution = models.JSONField(default=dict, blank=True)
    size_bytes = models.PositiveBigIntegerField(default=0)
    error_log = models.JSONField(default=list, blank=True)

    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="ml_datasets"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["modality", "status"], name="ml_dataset_mod_status_idx"),
        ]

    def __str__(self) -> str:
        return f"Dataset<{self.modality} {self.name}>"


class DatasetVersion(models.Model):
    """An immutable snapshot of a dataset's records at a point in time."""

    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE, related_name="versions")
    version = models.CharField(max_length=40, default="v1")
    record_count = models.PositiveIntegerField(default=0)
    class_distribution = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    notes = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["dataset", "version"], name="ml_dataset_version_unique"),
        ]

    def __str__(self) -> str:
        return f"DatasetVersion<{self.dataset.name} {self.version}>"


class DatasetRecord(models.Model):
    """One labelled sample stored in normalised form.

    ``payload`` holds the raw input (text, URL, UPI id, JSON for structured
    rows). ``label`` is always mapped to the internal ``DataLabel`` schema.
    Records that failed validation are kept with ``is_valid=False`` and an
    error message so staff can see what was rejected — they are never used for
    training.
    """

    dataset_version = models.ForeignKey(
        DatasetVersion, on_delete=models.CASCADE, related_name="records"
    )
    payload = models.TextField(blank=True)
    label = models.CharField(max_length=24, choices=DataLabel.choices, db_index=True)
    is_valid = models.BooleanField(default=True, db_index=True)
    error = models.CharField(max_length=300, blank=True)
    # Hash of the payload for duplicate detection.
    payload_hash = models.CharField(max_length=64, blank=True, db_index=True)
    extra = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["dataset_version", "is_valid"], name="ml_rec_valid_idx"),
            models.Index(fields=["dataset_version", "label"], name="ml_rec_label_idx"),
        ]

    def __str__(self) -> str:
        return f"Record<{self.label} valid={self.is_valid}>"

    @staticmethod
    def hash_payload(payload: str) -> str:
        return hashlib.sha256((payload or "").encode("utf-8", "ignore")).hexdigest()


class MLModel(models.Model):
    name = models.CharField(max_length=200)
    model_type = models.CharField(max_length=24, choices=ModelType.choices, db_index=True)
    version = models.CharField(max_length=40)
    backend = models.CharField(max_length=16, choices=ModelBackend.choices, default=ModelBackend.SKLEARN)
    status = models.CharField(max_length=16, choices=ModelStatus.choices, default=ModelStatus.TRAINED, db_index=True)

    dataset_version = models.ForeignKey(
        DatasetVersion, null=True, blank=True, on_delete=models.SET_NULL, related_name="models"
    )
    training_config = models.JSONField(default=dict, blank=True)
    metrics = models.JSONField(default=dict, blank=True)
    artifact = models.FileField(storage=model_artifact_storage, upload_to=_artifact_upload_to, null=True, blank=True)
    artifact_sha256 = models.CharField(max_length=64, blank=True)
    feature_count = models.PositiveIntegerField(default=0)
    training_duration_seconds = models.FloatField(default=0.0)

    changelog = models.TextField(blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="ml_models"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["model_type", "version"], name="ml_model_type_version_unique"),
        ]
        indexes = [
            models.Index(fields=["model_type", "status"], name="ml_model_type_status_idx"),
        ]

    def __str__(self) -> str:
        return f"MLModel<{self.model_type} {self.version} {self.status}>"

    @property
    def is_active(self) -> bool:
        return self.status == ModelStatus.ACTIVE


class TrainingJob(models.Model):
    model_type = models.CharField(max_length=24, choices=ModelType.choices, db_index=True)
    dataset = models.ForeignKey(Dataset, null=True, blank=True, on_delete=models.SET_NULL, related_name="jobs")
    dataset_version = models.ForeignKey(
        DatasetVersion, null=True, blank=True, on_delete=models.SET_NULL, related_name="jobs"
    )
    status = models.CharField(max_length=16, choices=TrainingJobStatus.choices, default=TrainingJobStatus.QUEUED, db_index=True)
    hyperparameters = models.JSONField(default=dict, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.FloatField(default=0.0)
    error_message = models.TextField(blank=True)
    created_model = models.ForeignKey(
        MLModel, null=True, blank=True, on_delete=models.SET_NULL, related_name="training_jobs"
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="ml_jobs"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def mark_running(self) -> None:
        self.status = TrainingJobStatus.RUNNING
        self.started_at = timezone.now()
        self.save(update_fields=["status", "started_at"])

    def mark_completed(self, model: MLModel | None = None) -> None:
        self.status = TrainingJobStatus.COMPLETED
        self.finished_at = timezone.now()
        if self.started_at:
            self.duration_seconds = (self.finished_at - self.started_at).total_seconds()
        if model is not None:
            self.created_model = model
        self.save(update_fields=["status", "finished_at", "duration_seconds", "created_model"])

    def mark_failed(self, error: str) -> None:
        self.status = TrainingJobStatus.FAILED
        self.finished_at = timezone.now()
        if self.started_at:
            self.duration_seconds = (self.finished_at - self.started_at).total_seconds()
        self.error_message = error[:2000]
        self.save(update_fields=["status", "finished_at", "duration_seconds", "error_message"])


class ModelEvaluation(models.Model):
    """Persisted evaluation metrics for a trained model on a held-out test set."""

    model = models.ForeignKey(MLModel, on_delete=models.CASCADE, related_name="evaluations")
    accuracy = models.FloatField(default=0.0)
    precision = models.FloatField(default=0.0)
    recall = models.FloatField(default=0.0)
    f1_score = models.FloatField(default=0.0)
    roc_auc = models.FloatField(null=True, blank=True)
    pr_auc = models.FloatField(null=True, blank=True)
    false_positive_rate = models.FloatField(default=0.0)
    false_negative_rate = models.FloatField(default=0.0)
    confusion_matrix = models.JSONField(default=list, blank=True)
    per_class_metrics = models.JSONField(default=dict, blank=True)
    test_sample_count = models.PositiveIntegerField(default=0)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"Eval<{self.model.name} F1={self.f1_score:.3f}>"
