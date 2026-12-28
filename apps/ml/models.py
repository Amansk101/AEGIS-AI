"""Persistence for the ML training subsystem.

Four models implement the dataset → training job → model registry pipeline:

* :class:`Dataset`        an uploaded, validated, versioned corpus.
* :class:`DatasetRecord`  one labelled sample inside a dataset.
* :class:`TrainingJob`    one execution of a training run (with its logs).
* :class:`MLModel`        a versioned, checked model artifact in the registry.

Nothing here stores raw user scan data: datasets are uploaded deliberately by
staff and never populated from user submissions.
"""

from __future__ import annotations

import hashlib

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.storage import private_media_storage

from .constants import (
    DatasetLabel,
    DatasetStatus,
    Modality,
    ModelStatus,
    ModelType,
    TrainingStatus,
)


class Dataset(models.Model):
    """A versioned, validated corpus of labelled samples for one modality."""

    name = models.CharField(max_length=160)
    version = models.CharField(max_length=40, default="v1")
    modality = models.CharField(max_length=16, choices=Modality.choices, db_index=True)
    description = models.TextField(blank=True)

    # Provenance / licensing (spec §2, §15).
    source = models.CharField(max_length=240, blank=True, help_text="Where the data came from.")
    license = models.CharField(max_length=160, blank=True, help_text="License or usage terms.")
    collection_date = models.DateField(null=True, blank=True)
    labeling_method = models.CharField(max_length=240, blank=True)
    intended_use = models.CharField(max_length=240, blank=True)
    known_limitations = models.TextField(blank=True)
    is_demo = models.BooleanField(
        default=False,
        help_text="Demo or smoke-test data can train candidates but can never back a production model.",
    )

    status = models.CharField(
        max_length=12, choices=DatasetStatus.choices, default=DatasetStatus.DRAFT, db_index=True
    )
    #: The original uploaded file (CSV / JSON / JSONL / TXT / ZIP).
    upload = models.FileField(
        storage=private_media_storage, upload_to="datasets/%Y/%m/", blank=True, null=True
    )
    original_filename = models.CharField(max_length=255, blank=True)
    size_bytes = models.PositiveBigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)

    #: Mapping of the dataset's own labels onto the internal schema.
    label_mapping = models.JSONField(default=dict, blank=True)
    #: Class distribution and aggregate counters (real, computed at import).
    stats = models.JSONField(default=dict, blank=True)
    #: Structured validation findings (missing values, duplicates, corruption).
    validation_report = models.JSONField(default=dict, blank=True)
    error_log = models.TextField(blank=True)

    is_archived = models.BooleanField(default=False, db_index=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="ml_datasets",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "ML dataset"
        verbose_name_plural = "ML datasets"
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["name", "version"], name="dataset_unique_name_version")
        ]
        indexes = [models.Index(fields=["modality", "status"], name="dataset_modality_status_idx")]

    def __str__(self) -> str:
        return f"{self.name} {self.version} ({self.get_modality_display()})"

    @property
    def record_count(self) -> int:
        return self.records.count()

    @property
    def valid_count(self) -> int:
        return self.records.filter(is_valid=True, is_duplicate=False).count()

    @property
    def status_badge(self) -> str:
        return {
            DatasetStatus.READY: "success",
            DatasetStatus.IMPORTING: "info",
            DatasetStatus.ERROR: "danger",
            DatasetStatus.ARCHIVED: "secondary",
        }.get(self.status, "warning")

    @property
    def is_trainable(self) -> bool:
        return self.status == DatasetStatus.READY and self.valid_count >= 4


class DatasetRecord(models.Model):
    """One labelled sample belonging to a dataset."""

    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE, related_name="records")
    content = models.TextField(help_text="The sample text / URL / UPI record.")
    label = models.CharField(max_length=16, choices=DatasetLabel.choices, db_index=True)
    original_label = models.CharField(max_length=64, blank=True)
    content_hash = models.CharField(max_length=64, db_index=True, editable=False)
    is_duplicate = models.BooleanField(default=False, db_index=True)
    is_valid = models.BooleanField(default=True, db_index=True)
    validation_error = models.CharField(max_length=200, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        indexes = [
            models.Index(fields=["dataset", "is_valid", "is_duplicate"], name="record_dataset_valid_idx"),
            models.Index(fields=["dataset", "label"], name="record_dataset_label_idx"),
        ]

    def __str__(self) -> str:
        return f"Record<{self.dataset_id} {self.label}>"

    def save(self, *args, **kwargs):
        self.content_hash = hashlib.sha256(
            (self.content or "").encode("utf-8", "ignore")
        ).hexdigest()
        super().save(*args, **kwargs)


class TrainingJob(models.Model):
    """One execution of a training run, with real timing and logs."""

    modality = models.CharField(max_length=16, choices=Modality.choices, db_index=True)
    model_type = models.CharField(max_length=32, choices=ModelType.choices)
    dataset = models.ForeignKey(
        Dataset, null=True, blank=True, on_delete=models.SET_NULL, related_name="training_jobs"
    )
    status = models.CharField(
        max_length=12, choices=TrainingStatus.choices, default=TrainingStatus.QUEUED, db_index=True
    )
    progress = models.PositiveSmallIntegerField(default=0)
    hyperparameters = models.JSONField(default=dict, blank=True)
    arguments = models.JSONField(default=dict, blank=True)
    model = models.ForeignKey(
        "ml.MLModel",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="training_jobs",
    )
    log = models.TextField(blank=True)
    error = models.TextField(blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.FloatField(default=0.0)
    executed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="ml_training_jobs",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        verbose_name = "ML training job"
        verbose_name_plural = "ML training jobs"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["modality", "status"], name="job_modality_status_idx")]

    def __str__(self) -> str:
        return f"TrainingJob<{self.modality} {self.model_type} {self.status}>"

    @property
    def status_badge(self) -> str:
        return {
            TrainingStatus.COMPLETED: "success",
            TrainingStatus.RUNNING: "info",
            TrainingStatus.QUEUED: "warning",
            TrainingStatus.FAILED: "danger",
            TrainingStatus.CANCELLED: "secondary",
        }.get(self.status, "secondary")

    def append_log(self, message: str) -> None:
        stamp = timezone.now().strftime("%Y-%m-%d %H:%M:%S")
        self.log = (self.log or "") + f"[{stamp}] {message}\n"
        self.save(update_fields=["log"])


class MLModel(models.Model):
    """A trained, versioned model artifact in the registry."""

    name = models.CharField(max_length=160)
    modality = models.CharField(max_length=16, choices=Modality.choices, db_index=True)
    model_type = models.CharField(max_length=32, choices=ModelType.choices)
    version = models.CharField(max_length=40, default="v1")
    status = models.CharField(
        max_length=12, choices=ModelStatus.choices, default=ModelStatus.CANDIDATE, db_index=True
    )

    dataset = models.ForeignKey(
        Dataset, null=True, blank=True, on_delete=models.SET_NULL, related_name="models"
    )
    dataset_version = models.CharField(max_length=64, blank=True)

    artifact_path = models.CharField(max_length=400, blank=True, help_text="Path relative to ML_ARTIFACT_DIR.")
    artifact_size = models.PositiveBigIntegerField(default=0)
    artifact_sha256 = models.CharField(max_length=64, blank=True)

    labels = models.JSONField(default=list, blank=True)
    feature_names = models.JSONField(default=list, blank=True)
    training_config = models.JSONField(default=dict, blank=True)
    #: All evaluation metrics, produced by a real held-out evaluation.
    metrics = models.JSONField(default=dict, blank=True)

    training_rows = models.PositiveIntegerField(default=0)
    test_rows = models.PositiveIntegerField(default=0)
    trained_at = models.DateTimeField(null=True, blank=True)
    changelog = models.TextField(blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="ml_models",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        verbose_name = "ML model"
        verbose_name_plural = "ML models"
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["name", "version"], name="mlmodel_unique_name_version"),
            models.UniqueConstraint(
                fields=["modality"],
                condition=models.Q(status="ACTIVE"),
                name="mlmodel_one_active_per_modality",
            ),
        ]
        indexes = [models.Index(fields=["modality", "status"], name="model_modality_status_idx")]

    def __str__(self) -> str:
        return f"{self.name} {self.version} ({self.get_modality_display()})"

    @property
    def is_active(self) -> bool:
        return self.status == ModelStatus.ACTIVE

    @property
    def status_badge(self) -> str:
        return {
            ModelStatus.ACTIVE: "success",
            ModelStatus.CANDIDATE: "info",
            ModelStatus.RETIRED: "secondary",
            ModelStatus.FAILED: "danger",
        }.get(self.status, "secondary")

    @property
    def accuracy(self) -> float:
        return float((self.metrics or {}).get("accuracy", 0.0))

    @property
    def precision(self) -> float:
        return float((self.metrics or {}).get("precision", 0.0))

    @property
    def recall(self) -> float:
        return float((self.metrics or {}).get("recall", 0.0))

    @property
    def f1_score(self) -> float:
        return float((self.metrics or {}).get("f1", 0.0))

    @property
    def roc_auc(self) -> float:
        value = (self.metrics or {}).get("roc_auc")
        return float(value) if value is not None else 0.0
