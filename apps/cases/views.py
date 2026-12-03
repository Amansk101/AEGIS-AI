"""Views for Cyber Case Management."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.audit.services import AuditAction, log_action
from apps.scanner.models import Scan

from . import services
from .forms import CaseForm, CaseNoteForm, CaseUpdateForm
from .models import InvestigationCase


def _get_authorized_case(request, reference_id: str) -> InvestigationCase:
    case = get_object_or_404(
        InvestigationCase.objects.select_related("owner").prefetch_related("scans__result", "notes__author"),
        reference_id=reference_id,
    )
    if case.owner_id != request.user.id and not request.user.is_staff:
        raise PermissionDenied("You do not have access to this investigation case.")
    return case


@login_required
def case_list(request):
    qs = (
        InvestigationCase.objects.select_related("owner")
        .annotate(
            scan_count=Count("scans", distinct=True),
            note_count=Count("notes", distinct=True),
        )
        .order_by("-updated_at", "-created_at")
    )
    if not request.user.is_staff:
        qs = qs.filter(owner=request.user)

    query = (request.GET.get("q") or "").strip()
    status = (request.GET.get("status") or "").strip().upper()
    priority = (request.GET.get("priority") or "").strip().upper()

    if query:
        qs = qs.filter(
            Q(reference_id__icontains=query)
            | Q(title__icontains=query)
            | Q(description__icontains=query)
        )
    if status in InvestigationCase.Status.values:
        qs = qs.filter(status=status)
    if priority in InvestigationCase.Priority.values:
        qs = qs.filter(priority=priority)

    paginator = Paginator(qs, 15)
    return render(
        request,
        "cases/list.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "query": query,
            "selected_status": status,
            "selected_priority": priority,
            "statuses": InvestigationCase.Status.choices,
            "priorities": InvestigationCase.Priority.choices,
        },
    )


@login_required
def case_create(request):
    form = CaseForm(request.POST or None, user=request.user)
    if request.method == "POST" and form.is_valid():
        case = form.save(commit=False)
        case.owner = request.user
        case.save()
        form.save_m2m()
        log_action(
            AuditAction.CASE_CREATED,
            request=request,
            target_type="InvestigationCase",
            target_id=case.reference_id,
            description=f"Created investigation case {case.reference_id}",
        )
        messages.success(request, f"Case {case.reference_id} created.")
        return redirect("cases:detail", reference_id=case.reference_id)
    return render(request, "cases/form.html", {"form": form, "mode": "create"})


@login_required
@require_POST
def create_from_scan(request, reference_id: str):
    scan = get_object_or_404(Scan.objects.select_related("result"), reference_id=reference_id)
    if scan.user_id != request.user.id and not request.user.is_staff:
        raise PermissionDenied("You cannot open a case from another user's scan.")

    res = getattr(scan, "result", None)
    priority = InvestigationCase.Priority.MEDIUM
    if res:
        if res.risk_level == "CRITICAL":
            priority = InvestigationCase.Priority.CRITICAL
        elif res.risk_level == "HIGH":
            priority = InvestigationCase.Priority.HIGH
        elif res.risk_level == "LOW":
            priority = InvestigationCase.Priority.LOW

    case = InvestigationCase.objects.create(
        owner=request.user,
        title=f"{scan.get_scan_type_display()} Investigation ({scan.reference_id})",
        description=(
            f"Opened from scan {scan.reference_id}"
            + (f" — Risk: {res.risk_level} ({res.risk_score}/100)." if res else ".")
        ),
        status=InvestigationCase.Status.INVESTIGATING,
        priority=priority,
    )
    case.scans.add(scan)
    log_action(
        AuditAction.CASE_CREATED,
        request=request,
        target_type="InvestigationCase",
        target_id=case.reference_id,
        description=f"Created case {case.reference_id} from scan {scan.reference_id}",
        metadata={"scan": scan.reference_id},
    )
    messages.success(request, f"Investigation case {case.reference_id} created from scan {scan.reference_id}.")
    return redirect("cases:detail", reference_id=case.reference_id)


@login_required
def case_detail(request, reference_id: str):
    case = _get_authorized_case(request, reference_id)
    update_form = CaseUpdateForm(instance=case, user=request.user)
    note_form = CaseNoteForm()
    return render(
        request,
        "cases/detail.html",
        {
            "case": case,
            "update_form": update_form,
            "note_form": note_form,
            "scans": case.scans.select_related("result").order_by("-created_at"),
            "notes": case.notes.select_related("author").order_by("created_at"),
        },
    )


@login_required
@require_POST
def case_update(request, reference_id: str):
    case = _get_authorized_case(request, reference_id)
    form = CaseUpdateForm(request.POST, instance=case, user=request.user)
    if form.is_valid():
        updated = form.save()
        log_action(
            AuditAction.CASE_UPDATED,
            request=request,
            target_type="InvestigationCase",
            target_id=updated.reference_id,
            description=f"Updated case {updated.reference_id} ({updated.status}, {updated.priority})",
        )
        messages.success(request, f"Case {updated.reference_id} updated.")
    else:
        messages.error(request, "Please check the case details and try again.")
    return redirect("cases:detail", reference_id=case.reference_id)


@login_required
@require_POST
def case_add_note(request, reference_id: str):
    case = _get_authorized_case(request, reference_id)
    form = CaseNoteForm(request.POST)
    if form.is_valid():
        note = form.save(commit=False)
        note.case = case
        note.author = request.user
        note.save()
        case.save(update_fields=["updated_at"])
        log_action(
            AuditAction.CASE_NOTE_ADDED,
            request=request,
            target_type="InvestigationCase",
            target_id=case.reference_id,
            description=f"Added investigation note to {case.reference_id}",
        )
        messages.success(request, "Investigation note recorded.")
    else:
        messages.error(request, "Note content cannot be empty.")
    return redirect("cases:detail", reference_id=case.reference_id)


@login_required
def case_export_json(request, reference_id: str):
    case = _get_authorized_case(request, reference_id)
    payload = services.build_case_json(case)
    log_action(
        AuditAction.REPORT_DOWNLOADED,
        request=request,
        target_type="InvestigationCase",
        target_id=case.reference_id,
        description="Downloaded investigation case JSON",
    )
    response = HttpResponse(payload, content_type="application/json; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="aegis-{case.reference_id}.json"'
    return response


@login_required
def case_print(request, reference_id: str):
    case = _get_authorized_case(request, reference_id)
    return render(
        request,
        "cases/print.html",
        {
            "case": case,
            "scans": case.scans.select_related("result").order_by("-created_at"),
            "notes": case.notes.select_related("author").order_by("created_at"),
        },
    )
