"""Delete expired private uploads (and optionally aged notifications).

Uploaded evidence is private and time-limited: every ``UploadedFile`` carries an
``expires_at`` deadline derived from ``AEGIS_UPLOAD_RETENTION_DAYS``. This command
enforces that retention policy and keeps the audit trail (which stores metadata
only) intact.
"""

from __future__ import annotations

from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.audit.services import AuditAction, log_action
from apps.notifications.models import Notification
from apps.scanner.models import UploadedFile


class Command(BaseCommand):
    help = "Purge expired private uploads and optionally aged read notifications."

    def add_arguments(self, parser):
        parser.add_argument(
            "--notifications-days",
            type=int,
            default=90,
            help="Delete read notifications older than this many days (0 disables).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would be deleted without deleting anything.",
        )

    def handle(self, *args, **options):
        dry_run: bool = options["dry_run"]
        notification_days: int = options["notifications_days"]
        now = timezone.now()

        expired = UploadedFile.objects.filter(expires_at__isnull=False, expires_at__lte=now)
        expired_count = expired.count()

        if dry_run:
            self.stdout.write(f"[dry-run] {expired_count} expired upload(s) would be removed.")
        else:
            removed = 0
            for upload in expired.iterator():
                try:
                    upload.delete()
                    removed += 1
                except Exception as exc:  # pragma: no cover - best effort
                    self.stderr.write(f"Could not delete upload {upload.pk}: {exc}")
            self.stdout.write(f"Removed {removed} expired upload(s).")
            if removed:
                log_action(
                    AuditAction.CONFIG_CHANGED,
                    description=f"Retention purge removed {removed} expired upload(s)",
                    metadata={"removed": removed},
                    severity="NOTICE",
                )

        if notification_days > 0:
            cutoff = now - timedelta(days=notification_days)
            stale = Notification.objects.filter(is_read=True, created_at__lt=cutoff)
            stale_count = stale.count()
            if dry_run:
                self.stdout.write(
                    f"[dry-run] {stale_count} read notification(s) older than "
                    f"{notification_days} day(s) would be removed."
                )
            else:
                deleted, _ = stale.delete()
                self.stdout.write(f"Removed {deleted} aged notification(s).")

        self.stdout.write(self.style.SUCCESS("Retention purge complete."))
