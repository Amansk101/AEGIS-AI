"""In-app notifications. Email is only ever attempted when SMTP is configured."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class NotificationKind(models.TextChoices):
    INFO = "INFO", "Information"
    SUCCESS = "SUCCESS", "Success"
    WARNING = "WARNING", "Warning"
    CRITICAL = "CRITICAL", "Critical"


class Notification(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notifications"
    )
    kind = models.CharField(
        max_length=12, choices=NotificationKind.choices, default=NotificationKind.INFO, db_index=True
    )
    title = models.CharField(max_length=160)
    body = models.TextField(blank=True)
    action_url = models.CharField(max_length=300, blank=True)
    action_label = models.CharField(max_length=60, blank=True)
    scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="notifications",
    )
    is_read = models.BooleanField(default=False, db_index=True)
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "is_read", "-created_at"], name="notif_user_read_time_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.title}"

    @property
    def badge_class(self) -> str:
        return {
            NotificationKind.INFO: "info",
            NotificationKind.SUCCESS: "success",
            NotificationKind.WARNING: "warning",
            NotificationKind.CRITICAL: "critical",
        }.get(self.kind, "info")

    @property
    def icon(self) -> str:
        return {
            NotificationKind.INFO: "info-circle",
            NotificationKind.SUCCESS: "check-circle",
            NotificationKind.WARNING: "exclamation-triangle",
            NotificationKind.CRITICAL: "shield-exclamation",
        }.get(self.kind, "info-circle")

    def mark_read(self) -> bool:
        if self.is_read:
            return False
        self.is_read = True
        self.read_at = timezone.now()
        self.save(update_fields=["is_read", "read_at"])
        return True


def email_notifications_enabled() -> bool:
    return bool(getattr(settings, "AEGIS_EMAIL_ENABLED", False))
