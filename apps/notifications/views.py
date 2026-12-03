"""Notification views."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import Notification

PAGE_SIZE = 20


@login_required
def notification_list(request):
    queryset = Notification.objects.filter(user=request.user).select_related("scan")
    unread_only = request.GET.get("filter") == "unread"
    if unread_only:
        queryset = queryset.filter(is_read=False)

    paginator = Paginator(queryset, PAGE_SIZE)
    page = paginator.get_page(request.GET.get("page"))
    return render(
        request,
        "notifications/list.html",
        {
            "page_obj": page,
            "unread_only": unread_only,
            "unread_total": Notification.objects.filter(user=request.user, is_read=False).count(),
        },
    )


@login_required
@require_POST
def mark_read(request, pk: int):
    notification = get_object_or_404(Notification, pk=pk, user=request.user)
    notification.mark_read()
    if notification.action_url:
        return redirect(notification.action_url)
    return redirect("notifications:list")


@login_required
@require_POST
def mark_all_read(request):
    updated = Notification.objects.filter(user=request.user, is_read=False).update(
        is_read=True, read_at=timezone.now()
    )
    messages.success(request, f"Marked {updated} notification(s) as read.")
    return redirect("notifications:list")


@login_required
@require_POST
def clear_all(request):
    deleted, _ = Notification.objects.filter(user=request.user, is_read=True).delete()
    messages.success(request, f"Removed {deleted} read notification(s).")
    return redirect("notifications:list")
