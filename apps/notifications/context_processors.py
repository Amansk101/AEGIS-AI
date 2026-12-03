"""Exposes the unread notification count to every template (navbar badge)."""

from __future__ import annotations


def unread_notifications(request):
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {"unread_notifications": 0, "latest_notifications": []}

    from .models import Notification

    queryset = Notification.objects.filter(user=user, is_read=False)
    return {
        "unread_notifications": queryset.count(),
        "latest_notifications": list(Notification.objects.filter(user=user)[:5]),
    }
