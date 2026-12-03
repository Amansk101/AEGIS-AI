"""Notification creation helpers."""

from __future__ import annotations

import logging

from django.conf import settings
from django.core.mail import send_mail

from apps.risk_engine.constants import RiskLevel

from .models import Notification, NotificationKind

logger = logging.getLogger("aegis.notifications")

HIGH_RISK_LEVELS = {RiskLevel.HIGH, RiskLevel.CRITICAL}


def notify(
    user,
    title: str,
    body: str = "",
    *,
    kind: str = NotificationKind.INFO,
    action_url: str = "",
    action_label: str = "",
    scan=None,
    send_email: bool = False,
) -> Notification:
    """Create an in-app notification (and optionally an email when SMTP is set)."""
    notification = Notification.objects.create(
        user=user,
        kind=kind,
        title=title[:160],
        body=body,
        action_url=action_url[:300],
        action_label=action_label[:60],
        scan=scan,
    )

    profile = getattr(user, "profile", None)
    email_allowed = bool(
        send_email
        and getattr(settings, "AEGIS_EMAIL_ENABLED", False)
        and profile is not None
        and profile.email_notifications
        and user.email
    )
    if email_allowed:
        try:
            send_mail(
                subject=f"[AEGIS AI] {title}",
                message=body or title,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[user.email],
                fail_silently=True,
            )
        except Exception:  # pragma: no cover - email must never break a request
            logger.exception("Notification email failed for user %s", getattr(user, "pk", None))

    return notification


def notify_scan_completed(user, scan, risk_level: str, risk_score: int) -> Notification:
    """Create the standard post-scan notification set."""
    from django.urls import reverse

    detail_url = reverse("scanner:result", kwargs={"reference_id": scan.reference_id})

    if risk_level in HIGH_RISK_LEVELS:
        return notify(
            user,
            f"High-risk finding in {scan.reference_id}",
            (
                f"AEGIS AI rated this {scan.get_scan_type_display().lower()} as {risk_level} "
                f"(score {risk_score}/100). Open the report to review the evidence and the "
                "recommended actions."
            ),
            kind=NotificationKind.CRITICAL if risk_level == RiskLevel.CRITICAL else NotificationKind.WARNING,
            action_url=detail_url,
            action_label="View report",
            scan=scan,
            send_email=True,
        )

    return notify(
        user,
        f"Scan completed · {scan.reference_id}",
        f"Risk level: {risk_level} (score {risk_score}/100).",
        kind=NotificationKind.SUCCESS,
        action_url=detail_url,
        action_label="View report",
        scan=scan,
    )


def notify_security_event(user, title: str, body: str = "", kind: str = NotificationKind.INFO) -> Notification:
    return notify(user, title, body, kind=kind, action_url="/accounts/security/", action_label="Review account")
