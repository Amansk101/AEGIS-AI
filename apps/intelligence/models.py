"""Threat intelligence: curated indicators plus user-submitted reports.

Rule: a user submission is *never* auto-promoted to a verified threat. Only an
administrator can verify an indicator, and every verification is audit-logged.
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from django.conf import settings
from django.db import models
from django.utils import timezone


def normalise_indicator_value(indicator_type: str, value: str) -> str:
    """Canonical form used for lookups and de-duplication."""
    raw = (value or "").strip()
    if indicator_type in {ThreatIndicator.IndicatorType.PHISHING_DOMAIN, ThreatIndicator.IndicatorType.MALICIOUS_URL}:
        raw = raw.lower()
        if "://" in raw:
            parts = urlsplit(raw)
            host = parts.netloc.split("@")[-1]
            if indicator_type == ThreatIndicator.IndicatorType.PHISHING_DOMAIN:
                return host.lstrip("www.")
        return raw.rstrip("/")
    if indicator_type == ThreatIndicator.IndicatorType.SCAM_PHONE:
        return "".join(ch for ch in raw if ch.isdigit() or ch == "+")
    if indicator_type == ThreatIndicator.IndicatorType.SUSPICIOUS_UPI:
        return raw.lower()
    return raw.lower()


def hash_indicator(indicator_type: str, value: str) -> str:
    normalised = normalise_indicator_value(indicator_type, value)
    return hashlib.sha256(f"{indicator_type}:{normalised}".encode("utf-8")).hexdigest()


class ThreatIndicator(models.Model):
    class IndicatorType(models.TextChoices):
        PHISHING_DOMAIN = "PHISHING_DOMAIN", "Phishing domain"
        MALICIOUS_URL = "MALICIOUS_URL", "Malicious URL"
        SCAM_PHONE = "SCAM_PHONE", "Scam phone number"
        SUSPICIOUS_UPI = "SUSPICIOUS_UPI", "Suspicious UPI ID"
        FRAUD_MESSAGE_PATTERN = "FRAUD_MESSAGE_PATTERN", "Fraud message pattern"
        QR_THREAT = "QR_THREAT", "QR-related threat"
        OTHER = "OTHER", "Other"

    class Source(models.TextChoices):
        ADMIN = "ADMIN", "Administrator"
        USER_REPORT = "USER_REPORT", "User report"
        INTERNAL_ANALYSIS = "INTERNAL_ANALYSIS", "AEGIS internal analysis"
        EXTERNAL_FEED = "EXTERNAL_FEED", "External feed"

    class VerificationStatus(models.TextChoices):
        UNVERIFIED = "UNVERIFIED", "Unverified"
        PENDING_REVIEW = "PENDING_REVIEW", "Pending review"
        VERIFIED = "VERIFIED", "Verified"
        REJECTED = "REJECTED", "Rejected"
        EXPIRED = "EXPIRED", "Expired"

    indicator_type = models.CharField(max_length=32, choices=IndicatorType.choices, db_index=True)
    value = models.CharField(max_length=2048)
    value_hash = models.CharField(max_length=64, db_index=True, editable=False)
    title = models.CharField(max_length=200, blank=True)
    description = models.TextField(blank=True)
    source = models.CharField(
        max_length=24, choices=Source.choices, default=Source.ADMIN, db_index=True
    )
    source_detail = models.CharField(
        max_length=200, blank=True, help_text="Provider name or internal reference."
    )
    confidence = models.FloatField(default=0.5, help_text="0.0 – 1.0 confidence in the indicator.")
    verification_status = models.CharField(
        max_length=16,
        choices=VerificationStatus.choices,
        default=VerificationStatus.UNVERIFIED,
        db_index=True,
    )
    verification_note = models.CharField(max_length=300, blank=True)
    tags = models.JSONField(default=list, blank=True)
    first_seen = models.DateTimeField(default=timezone.now, db_index=True)
    last_seen = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_indicators",
    )
    verified_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="verified_indicators",
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen"]
        verbose_name = "Threat indicator"
        verbose_name_plural = "Threat indicators"
        constraints = [
            models.UniqueConstraint(
                fields=["indicator_type", "value_hash"], name="indicator_unique_type_value"
            )
        ]
        indexes = [
            models.Index(fields=["indicator_type", "verification_status"], name="indicator_type_status_idx"),
            models.Index(fields=["-last_seen"], name="indicator_last_seen_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.get_indicator_type_display()}: {self.value[:60]}"

    def save(self, *args, **kwargs):
        self.value_hash = hash_indicator(self.indicator_type, self.value)
        super().save(*args, **kwargs)

    @property
    def is_active(self) -> bool:
        if self.verification_status != self.VerificationStatus.VERIFIED:
            return False
        if self.expires_at and self.expires_at <= timezone.now():
            return False
        return True

    @property
    def status_badge(self) -> str:
        return {
            self.VerificationStatus.VERIFIED: "success",
            self.VerificationStatus.PENDING_REVIEW: "warning",
            self.VerificationStatus.REJECTED: "danger",
            self.VerificationStatus.EXPIRED: "secondary",
        }.get(self.verification_status, "secondary")

    def touch(self) -> None:
        self.last_seen = timezone.now()
        self.save(update_fields=["last_seen", "updated_at"])


class ThreatReport(models.Model):
    """A user-submitted suspicion awaiting administrator review."""

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending review"
        UNDER_REVIEW = "UNDER_REVIEW", "Under review"
        VERIFIED = "VERIFIED", "Verified by admin"
        REJECTED = "REJECTED", "Rejected"

    reporter = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="threat_reports"
    )
    indicator_type = models.CharField(
        max_length=32, choices=ThreatIndicator.IndicatorType.choices
    )
    value = models.CharField(max_length=2048)
    description = models.TextField(blank=True)
    scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="threat_reports",
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="reviewed_threat_reports",
    )
    review_note = models.CharField(max_length=300, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    promoted_indicator = models.ForeignKey(
        ThreatIndicator,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="source_reports",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "User threat report"
        verbose_name_plural = "User threat reports"
        indexes = [
            models.Index(fields=["status", "-created_at"], name="report_status_time_idx"),
            models.Index(fields=["reporter", "-created_at"], name="report_reporter_time_idx"),
        ]

    def __str__(self) -> str:
        return f"ThreatReport<{self.indicator_type} {self.value[:40]}>"

    @property
    def status_badge(self) -> str:
        return {
            self.Status.PENDING: "warning",
            self.Status.UNDER_REVIEW: "info",
            self.Status.VERIFIED: "success",
            self.Status.REJECTED: "danger",
        }.get(self.status, "secondary")


class DatasetSample(models.Model):
    """Labeled, redacted dataset example for detector evaluation & fine-tuning readiness."""

    class Label(models.TextChoices):
        SCAM = "SCAM", "Scam"
        LEGITIMATE = "LEGITIMATE", "Legitimate"
        SUSPICIOUS = "SUSPICIOUS", "Suspicious"
        NEEDS_REVIEW = "NEEDS_REVIEW", "Needs Review"

    class VerificationStatus(models.TextChoices):
        PENDING = "PENDING", "Pending verification"
        VERIFIED = "VERIFIED", "Verified"
        REJECTED = "REJECTED", "Rejected"

    input_type = models.CharField(max_length=16, db_index=True)
    safe_text = models.TextField(help_text="Redacted or synthetic sample text/URL/UPI payload (no raw PII).")
    label = models.CharField(max_length=16, choices=Label.choices, db_index=True)
    scam_category = models.CharField(max_length=64, blank=True, db_index=True)
    evidence_indicators = models.JSONField(default=list, blank=True)
    data_source = models.CharField(max_length=80, default="curated", blank=True)
    verification_status = models.CharField(
        max_length=16,
        choices=VerificationStatus.choices,
        default=VerificationStatus.PENDING,
        db_index=True,
    )
    notes = models.CharField(max_length=300, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_dataset_samples",
    )
    verified_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="verified_dataset_samples",
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["input_type", "verification_status"], name="dataset_type_status_idx"),
            models.Index(fields=["label", "verification_status"], name="dataset_label_status_idx"),
        ]

    def __str__(self) -> str:
        return f"DatasetSample<{self.input_type} {self.label}>"


class EvaluationRun(models.Model):
    """Persisted metrics from running deterministic detectors against verified DatasetSamples."""

    engine_version = models.CharField(max_length=40, default="aegis-risk-engine/1.0")
    dataset_version = models.CharField(max_length=64, default="verified-dataset")
    total_samples = models.PositiveIntegerField(default=0)
    scam_positive_count = models.PositiveIntegerField(default=0)
    precision = models.FloatField(default=0.0)
    recall = models.FloatField(default=0.0)
    f1_score = models.FloatField(default=0.0)
    false_positive_rate = models.FloatField(default=0.0)
    false_negative_rate = models.FloatField(default=0.0)
    per_scanner_metrics = models.JSONField(default=dict, blank=True)
    notes = models.TextField(blank=True)
    executed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="evaluation_runs",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"EvaluationRun<{self.created_at:%Y-%m-%d %H:%M} F1={self.f1_score:.2f}>"
