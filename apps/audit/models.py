"""Audit logging.

Every security-relevant action is recorded so that administrators can answer
"who did what, when, and from where". Logs store metadata only — never message
bodies, credentials or uploaded file contents.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class AuditAction(models.TextChoices):
    LOGIN_SUCCESS = "LOGIN_SUCCESS", "Login success"
    LOGIN_FAILED = "LOGIN_FAILED", "Login failed"
    LOGOUT = "LOGOUT", "Logout"
    REGISTER = "REGISTER", "Account registered"
    PASSWORD_CHANGE = "PASSWORD_CHANGE", "Password changed"
    PASSWORD_RESET_REQUEST = "PASSWORD_RESET_REQUEST", "Password reset requested"
    PASSWORD_RESET_COMPLETE = "PASSWORD_RESET_COMPLETE", "Password reset completed"
    PROFILE_UPDATE = "PROFILE_UPDATE", "Profile updated"
    ACCOUNT_DELETE = "ACCOUNT_DELETE", "Account deleted"
    SCAN_CREATED = "SCAN_CREATED", "Scan submitted"
    SCAN_COMPLETED = "SCAN_COMPLETED", "Scan completed"
    SCAN_FAILED = "SCAN_FAILED", "Scan failed"
    SCAN_DELETED = "SCAN_DELETED", "Scan deleted"
    SCAN_FEEDBACK = "SCAN_FEEDBACK", "Scan feedback submitted"
    REPORT_DOWNLOADED = "REPORT_DOWNLOADED", "Report downloaded"
    REPORT_VIEWED = "REPORT_VIEWED", "Report viewed"
    THREAT_REPORT_SUBMITTED = "THREAT_REPORT_SUBMITTED", "Threat report submitted"
    THREAT_INDICATOR_CREATED = "THREAT_INDICATOR_CREATED", "Threat indicator created"
    THREAT_INDICATOR_VERIFIED = "THREAT_INDICATOR_VERIFIED", "Threat indicator verified"
    THREAT_INDICATOR_REJECTED = "THREAT_INDICATOR_REJECTED", "Threat indicator rejected"
    DATASET_UPDATED = "DATASET_UPDATED", "Dataset sample updated"
    EVALUATION_RUN = "EVALUATION_RUN", "Detector evaluation executed"
    CASE_CREATED = "CASE_CREATED", "Investigation case created"
    CASE_UPDATED = "CASE_UPDATED", "Investigation case updated"
    CASE_NOTE_ADDED = "CASE_NOTE_ADDED", "Case note added"
    USER_SUSPENDED = "USER_SUSPENDED", "User suspended"
    USER_REACTIVATED = "USER_REACTIVATED", "User reactivated"
    RATE_LIMITED = "RATE_LIMITED", "Rate limit triggered"
    SUSPICIOUS_REQUEST = "SUSPICIOUS_REQUEST", "Suspicious request blocked"
    ASSISTANT_MESSAGE = "ASSISTANT_MESSAGE", "Assistant message"
    CONFIG_CHANGED = "CONFIG_CHANGED", "Configuration changed"
    CONTACT_MESSAGE = "CONTACT_MESSAGE", "Contact message received"
    ML_DATASET_UPLOADED = "ML_DATASET_UPLOADED", "ML dataset uploaded"
    ML_DATASET_IMPORTED = "ML_DATASET_IMPORTED", "ML dataset imported"
    ML_TRAINING_STARTED = "ML_TRAINING_STARTED", "ML training started"
    ML_TRAINING_COMPLETED = "ML_TRAINING_COMPLETED", "ML training completed"
    ML_TRAINING_FAILED = "ML_TRAINING_FAILED", "ML training failed"
    MODEL_ACTIVATED = "MODEL_ACTIVATED", "ML model activated"
    MODEL_DEACTIVATED = "MODEL_DEACTIVATED", "ML model deactivated"
    MODEL_ROLLED_BACK = "MODEL_ROLLED_BACK", "ML model rolled back"


class AuditSeverity(models.TextChoices):
    INFO = "INFO", "Info"
    NOTICE = "NOTICE", "Notice"
    WARNING = "WARNING", "Warning"
    CRITICAL = "CRITICAL", "Critical"


class AuditLog(models.Model):
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_entries",
    )
    actor_label = models.CharField(
        max_length=150,
        blank=True,
        help_text="Username at the time of the event, kept if the account is deleted.",
    )
    action = models.CharField(max_length=48, choices=AuditAction.choices, db_index=True)
    severity = models.CharField(
        max_length=12, choices=AuditSeverity.choices, default=AuditSeverity.INFO, db_index=True
    )
    target_type = models.CharField(max_length=64, blank=True)
    target_id = models.CharField(max_length=64, blank=True)
    description = models.CharField(max_length=400, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    request_id = models.CharField(max_length=64, blank=True, db_index=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Audit log entry"
        verbose_name_plural = "Audit log entries"
        indexes = [
            models.Index(fields=["-created_at", "action"], name="audit_time_action_idx"),
            models.Index(fields=["actor", "-created_at"], name="audit_actor_time_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.action} ({self.actor_label or 'anonymous'})"

    @property
    def action_label(self) -> str:
        return AuditAction(self.action).label if self.action in AuditAction.values else self.action
