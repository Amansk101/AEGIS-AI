"""The scan domain: submissions, results, evidence and private uploads."""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.core.storage import private_media_storage
from apps.risk_engine.constants import (
    EvidenceSource,
    IndicatorCategory,
    RiskLevel,
    ScanType,
)

ENGINE_VERSION = "aegis-risk-engine/1.0"


class ScanStatus(models.TextChoices):
    PENDING = "PENDING", "Pending"
    COMPLETED = "COMPLETED", "Completed"
    FAILED = "FAILED", "Failed"


def generate_reference_id() -> str:
    """Human-readable, non-sequential report reference (e.g. ``AEG-7F3A2C91``)."""
    return f"AEG-{secrets.token_hex(4).upper()}"


SAFE_UPLOAD_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".webp",
    ".mp3", ".wav", ".ogg", ".webm", ".m4a", ".flac",
}


def private_upload_to(instance, filename: str) -> str:
    extension = os.path.splitext(filename or "")[1].lower()
    if len(extension) > 8 or extension not in SAFE_UPLOAD_EXTENSIONS:
        extension = ""
    return f"{instance.user_id or 'anon'}/{uuid.uuid4().hex}{extension}"


class UploadedFile(models.Model):
    """A user-supplied artefact stored outside the public web root."""

    class Kind(models.TextChoices):
        IMAGE = "IMAGE", "Image"
        AUDIO = "AUDIO", "Audio"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="uploaded_files"
    )
    scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="files",
    )
    kind = models.CharField(max_length=10, choices=Kind.choices)
    file = models.FileField(storage=private_media_storage, upload_to=private_upload_to)
    original_name = models.CharField(max_length=255, blank=True)
    content_type = models.CharField(max_length=120, blank=True)
    size_bytes = models.PositiveBigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(
        null=True, blank=True, help_text="Retention deadline enforced by purge_expired_data."
    )

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["user", "-created_at"], name="upload_user_time_idx")]

    def __str__(self) -> str:
        return f"{self.kind} upload {self.pk} ({self.original_name or self.file.name})"

    @property
    def is_expired(self) -> bool:
        return bool(self.expires_at and self.expires_at <= timezone.now())

    def delete(self, *args, **kwargs):
        """Remove the underlying blob together with the row."""
        stored_name = self.file.name if self.file else ""
        result = super().delete(*args, **kwargs)
        if stored_name:
            try:
                private_media_storage.delete(stored_name)
            except OSError:  # pragma: no cover - best effort cleanup
                pass
        return result


class Scan(models.Model):
    """A single analysis request submitted by a user."""

    reference_id = models.CharField(max_length=24, unique=True, default=generate_reference_id, db_index=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="scans", db_index=True
    )
    scan_type = models.CharField(max_length=16, choices=ScanType.choices, db_index=True)
    status = models.CharField(
        max_length=12, choices=ScanStatus.choices, default=ScanStatus.PENDING, db_index=True
    )
    label = models.CharField(max_length=160, blank=True, help_text="Short user-facing summary.")
    # Masked, truncated copy of the analysed text — never the raw artefact.
    input_preview = models.TextField(blank=True)
    input_hash = models.CharField(max_length=64, blank=True, db_index=True)
    failure_reason = models.CharField(max_length=300, blank=True)
    engine_version = models.CharField(max_length=40, default=ENGINE_VERSION)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "-created_at"], name="scan_user_time_idx"),
            models.Index(fields=["user", "scan_type"], name="scan_user_type_idx"),
            models.Index(fields=["status", "-created_at"], name="scan_status_time_idx"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(reference_id=""),
                name="scan_reference_not_empty",
            )
        ]

    def __str__(self) -> str:
        return f"{self.reference_id} · {self.get_scan_type_display()}"

    # ------------------------------------------------------------------ #
    @staticmethod
    def hash_input(value: str) -> str:
        return hashlib.sha256((value or "").encode("utf-8", "ignore")).hexdigest()

    @property
    def is_completed(self) -> bool:
        return self.status == ScanStatus.COMPLETED

    @property
    def is_high_risk(self) -> bool:
        result = getattr(self, "result", None)
        return bool(result and result.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL})

    @property
    def risk_level(self) -> str:
        result = getattr(self, "result", None)
        return result.risk_level if result else ""


class ScanResult(models.Model):
    """The persisted outcome of the central risk engine."""

    scan = models.OneToOneField(Scan, on_delete=models.CASCADE, related_name="result", primary_key=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    risk_level = models.CharField(
        max_length=16, choices=RiskLevel.choices, default=RiskLevel.NEEDS_REVIEW, db_index=True
    )
    confidence = models.FloatField(default=0.0)
    explanation = models.TextField(blank=True)
    ai_narrative = models.TextField(
        blank=True,
        help_text="Optional Gemini elaboration of the deterministic explanation.",
    )
    summary = models.CharField(max_length=300, blank=True)
    indicators = models.JSONField(default=list, blank=True)
    recommendations = models.JSONField(default=list, blank=True)
    limitations = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["risk_level", "-created_at"], name="result_level_time_idx"),
            models.Index(fields=["-risk_score"], name="result_score_idx"),
        ]

    def __str__(self) -> str:
        return f"Result<{self.scan.reference_id}> {self.risk_level} {self.risk_score}"

    @property
    def confidence_percent(self) -> int:
        return int(round((self.confidence or 0) * 100))

    @property
    def indicator_count(self) -> int:
        return len(self.indicators or [])


class Evidence(models.Model):
    """One deduplicated observation that contributed to a result."""

    result = models.ForeignKey(ScanResult, on_delete=models.CASCADE, related_name="evidence_items")
    key = models.CharField(max_length=120, db_index=True)
    category = models.CharField(max_length=40, choices=IndicatorCategory.choices, db_index=True)
    label = models.CharField(max_length=160)
    description = models.TextField(blank=True)
    weight = models.PositiveSmallIntegerField(default=0)
    severity = models.CharField(max_length=12, default="MEDIUM")
    confidence = models.FloatField(default=0.7)
    snippet = models.CharField(max_length=280, blank=True)
    source = models.CharField(max_length=16, choices=EvidenceSource.choices, default=EvidenceSource.RULE)
    order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["order", "-weight"]
        verbose_name_plural = "Evidence"
        indexes = [models.Index(fields=["category"], name="evidence_category_idx")]
        constraints = [
            models.UniqueConstraint(
                fields=["result", "key"], name="evidence_unique_key_per_result"
            )
        ]

    def __str__(self) -> str:
        return f"{self.label} (+{self.weight})"


class ScanFeedback(models.Model):
    """User-supplied accuracy feedback on a completed scan result.

    Feedback is stored for evaluation and review only; it never automatically
    modifies the risk engine or promotes any indicator to verified status.
    """

    class Verdict(models.TextChoices):
        CORRECT = "CORRECT", "Correct detection"
        INCORRECT = "INCORRECT", "Incorrect detection"
        UNSURE = "UNSURE", "Unsure"

    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="feedback_entries")
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="scan_feedback"
    )
    verdict = models.CharField(max_length=16, choices=Verdict.choices, db_index=True)
    note = models.CharField(max_length=400, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        constraints = [
            models.UniqueConstraint(fields=["scan", "user"], name="unique_feedback_per_scan_user")
        ]
        indexes = [models.Index(fields=["verdict", "-created_at"], name="feedback_verdict_idx")]

    def __str__(self) -> str:
        return f"Feedback<{self.scan.reference_id} {self.verdict}>"
