"""Report views: Reports Center, HTML, Print, PDF, CSV (formula-safe), and JSON exports."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from apps.audit.services import AuditAction, log_action
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan

from . import services

PAGE_SIZE = 15


def _scan_for(request, reference_id: str) -> Scan:
    scan = get_object_or_404(Scan.objects.select_related("result"), reference_id=reference_id)
    if scan.user_id != request.user.pk and not request.user.is_staff:
        raise PermissionDenied("You do not have access to this report.")
    return scan


@login_required
def index(request):
    scans = (
        Scan.objects.filter(user=request.user)
        .select_related("result")
        .exclude(status="PENDING")
        .order_by("-created_at")
    )
    query = (request.GET.get("q") or "").strip()
    scan_type = (request.GET.get("type") or "").strip().upper()
    risk_level = (request.GET.get("risk") or "").strip().upper()

    if query:
        scans = scans.filter(
            Q(reference_id__icontains=query)
            | Q(label__icontains=query)
            | Q(input_preview__icontains=query)
        )
    if scan_type in ScanType.values:
        scans = scans.filter(scan_type=scan_type)
    else:
        scan_type = ""
    if risk_level in RiskLevel.values:
        scans = scans.filter(result__risk_level=risk_level)
    else:
        risk_level = ""

    paginator = Paginator(scans, PAGE_SIZE)
    return render(
        request,
        "reports/index.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "query": query,
            "scan_type": scan_type,
            "risk_level": risk_level,
            "scan_types": ScanType.choices,
            "risk_levels": RiskLevel.choices,
        },
    )


@login_required
def report_view(request, reference_id: str):
    scan = _scan_for(request, reference_id)
    if not hasattr(scan, "result"):
        messages.info(request, "This scan has not produced a report yet.")
        return redirect("scanner:history")

    log_action(
        AuditAction.REPORT_VIEWED,
        request=request,
        target_type="Scan",
        target_id=scan.reference_id,
        description="Full report viewed",
    )
    return render(
        request,
        "reports/report.html",
        {**services.build_report_context(scan), "print_mode": False},
    )


@login_required
def report_print(request, reference_id: str):
    scan = _scan_for(request, reference_id)
    if not hasattr(scan, "result"):
        raise Http404("No report available for this scan.")
    return render(
        request,
        "reports/print.html",
        {**services.build_report_context(scan), "print_mode": True},
    )


@login_required
def report_pdf(request, reference_id: str):
    scan = _scan_for(request, reference_id)
    if not hasattr(scan, "result"):
        raise Http404("No report available for this scan.")

    try:
        payload = services.build_pdf(scan)
    except services.PdfUnavailable:
        messages.warning(
            request,
            "PDF export is not enabled on this deployment because no PDF renderer is "
            "installed. The print view opens instead — use your browser's 'Save as PDF'.",
        )
        return redirect("reports:print", reference_id=scan.reference_id)

    log_action(
        AuditAction.REPORT_DOWNLOADED,
        request=request,
        target_type="Scan",
        target_id=scan.reference_id,
        description="Report exported as PDF",
    )
    filename = f"AEGIS-AI-{scan.reference_id}-{timezone.localdate():%Y%m%d}.pdf"
    response = HttpResponse(payload, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["X-Content-Type-Options"] = "nosniff"
    return response


@login_required
def report_csv(request, reference_id: str):
    scan = _scan_for(request, reference_id)
    if not hasattr(scan, "result"):
        raise Http404("No report available for this scan.")

    payload = services.build_csv(scan)
    log_action(
        AuditAction.REPORT_DOWNLOADED,
        request=request,
        target_type="Scan",
        target_id=scan.reference_id,
        description="Report exported as CSV",
    )
    filename = f"AEGIS-AI-{scan.reference_id}-{timezone.localdate():%Y%m%d}.csv"
    response = HttpResponse(payload, content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["X-Content-Type-Options"] = "nosniff"
    return response


@login_required
def report_json(request, reference_id: str):
    scan = _scan_for(request, reference_id)
    if not hasattr(scan, "result"):
        raise Http404("No report available for this scan.")

    payload = services.build_json(scan)
    log_action(
        AuditAction.REPORT_DOWNLOADED,
        request=request,
        target_type="Scan",
        target_id=scan.reference_id,
        description="Report exported as JSON",
    )
    filename = f"AEGIS-AI-{scan.reference_id}-{timezone.localdate():%Y%m%d}.json"
    response = HttpResponse(payload, content_type="application/json; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["X-Content-Type-Options"] = "nosniff"
    return response
