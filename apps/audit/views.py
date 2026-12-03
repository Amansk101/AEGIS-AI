"""Audit log explorer (administrators only)."""

from __future__ import annotations

import csv
from datetime import timedelta

from django.contrib.auth.decorators import user_passes_test
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, render
from django.utils import timezone

from .models import AuditAction, AuditLog, AuditSeverity

staff_required = user_passes_test(
    lambda user: bool(user.is_authenticated and user.is_staff), login_url="accounts:login"
)

PAGE_SIZE = 30


def _filtered(request):
    queryset = AuditLog.objects.select_related("actor")
    query = (request.GET.get("q") or "").strip()
    action = (request.GET.get("action") or "").strip().upper()
    severity = (request.GET.get("severity") or "").strip().upper()
    window = (request.GET.get("window") or "").strip()

    if query:
        queryset = queryset.filter(
            Q(actor_label__icontains=query)
            | Q(description__icontains=query)
            | Q(target_id__icontains=query)
            | Q(request_id__icontains=query)
        )
    if action in AuditAction.values:
        queryset = queryset.filter(action=action)
    if severity in AuditSeverity.values:
        queryset = queryset.filter(severity=severity)
    if window in {"1", "7", "30"}:
        since = timezone.now() - timedelta(days=int(window))
        queryset = queryset.filter(created_at__gte=since)

    return queryset, {"query": query, "action": action, "severity": severity, "window": window}


@staff_required
def log_list(request):
    queryset, filters = _filtered(request)
    paginator = Paginator(queryset.order_by("-created_at"), PAGE_SIZE)
    return render(
        request,
        "audit/list.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "actions": AuditAction.choices,
            "severities": AuditSeverity.choices,
            "filters": filters,
        },
    )


@staff_required
def log_detail(request, pk: int):
    entry = get_object_or_404(AuditLog.objects.select_related("actor"), pk=pk)
    return render(request, "audit/detail.html", {"entry": entry})


@staff_required
def export_csv(request):
    queryset, filters = _filtered(request)
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = (
        f'attachment; filename="aegis-audit-{timezone.localdate():%Y%m%d}.csv"'
    )
    writer = csv.writer(response)
    writer.writerow(
        ["timestamp", "action", "severity", "actor", "target_type", "target_id",
         "description", "ip_address", "request_id"]
    )
    for entry in queryset.order_by("-created_at")[:5000]:
        writer.writerow(
            [
                timezone.localtime(entry.created_at).strftime("%Y-%m-%d %H:%M:%S"),
                entry.action,
                entry.severity,
                entry.actor_label or "anonymous",
                entry.target_type,
                entry.target_id,
                entry.description,
                entry.ip_address or "",
                entry.request_id,
            ]
        )
    return response
