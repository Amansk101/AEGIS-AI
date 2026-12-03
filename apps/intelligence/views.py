"""Threat intelligence views (user reporting + administrator review)."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.audit.services import AuditAction, log_action
from apps.core.ratelimit import RateLimitExceeded, enforce
from apps.risk_engine.constants import ScanType
from apps.scanner.models import ScanFeedback

from . import services
from .forms import DatasetSampleForm, ThreatIndicatorForm, ThreatReportForm
from .models import DatasetSample, EvaluationRun, ThreatIndicator, ThreatReport

staff_required = user_passes_test(
    lambda user: bool(user.is_authenticated and user.is_staff), login_url="accounts:login"
)

PAGE_SIZE = 20


# --------------------------------------------------------------------------- #
# user side
# --------------------------------------------------------------------------- #
@login_required
def my_reports(request):
    reports = ThreatReport.objects.filter(reporter=request.user).select_related("promoted_indicator")
    paginator = Paginator(reports, PAGE_SIZE)
    return render(
        request,
        "intelligence/my_reports.html",
        {"page_obj": paginator.get_page(request.GET.get("page"))},
    )


@login_required
def submit_report(request):
    form = ThreatReportForm(request.POST or None)

    if request.method == "POST":
        try:
            enforce(request, "threat_report", "scanner_submit")
        except RateLimitExceeded:
            messages.error(request, "Too many reports submitted. Please try again later.")
            return render(request, "intelligence/submit_report.html", {"form": form}, status=429)

        if form.is_valid():
            report = form.save(commit=False)
            report.reporter = request.user
            report.status = ThreatReport.Status.PENDING
            report.save()

            log_action(
                AuditAction.THREAT_REPORT_SUBMITTED,
                request=request,
                target_type="ThreatReport",
                target_id=report.pk,
                description="User submitted a threat report",
                metadata={"indicator_type": report.indicator_type},
            )
            messages.success(
                request,
                "Thank you. Your report has been queued for human review. AEGIS AI never treats a "
                "user submission as verified until an administrator confirms it.",
            )
            return redirect("intelligence:my_reports")

    return render(
        request,
        "intelligence/submit_report.html",
        {
            "form": form,
            "policy_note": (
                "Reports are reviewed by a human administrator before they influence any verdict. "
                "Do not submit personal data that is not needed to identify the threat."
            ),
        },
    )


# --------------------------------------------------------------------------- #
# administrator side
# --------------------------------------------------------------------------- #
@staff_required
def indicator_list(request):
    query = (request.GET.get("q") or "").strip()
    status = (request.GET.get("status") or "").strip().upper()
    indicator_type = (request.GET.get("type") or "").strip().upper()

    indicators = ThreatIndicator.objects.select_related("verified_by", "created_by")
    if query:
        indicators = indicators.filter(Q(value__icontains=query) | Q(title__icontains=query))
    if status in ThreatIndicator.VerificationStatus.values:
        indicators = indicators.filter(verification_status=status)
    if indicator_type in ThreatIndicator.IndicatorType.values:
        indicators = indicators.filter(indicator_type=indicator_type)

    paginator = Paginator(indicators.order_by("-last_seen"), PAGE_SIZE)
    return render(
        request,
        "intelligence/indicator_list.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "query": query,
            "status": status,
            "indicator_type": indicator_type,
            "statuses": ThreatIndicator.VerificationStatus.choices,
            "types": ThreatIndicator.IndicatorType.choices,
        },
    )


@staff_required
def indicator_create(request):
    form = ThreatIndicatorForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        services.create_indicator(
            admin=request.user,
            indicator_type=form.cleaned_data["indicator_type"],
            value=form.cleaned_data["value"],
            title=form.cleaned_data.get("title", ""),
            description=form.cleaned_data.get("description", ""),
            confidence=form.cleaned_data.get("confidence") or 0.8,
            tags=form.cleaned_data.get("tags_input") or [],
            expires_at=form.cleaned_data.get("expires_at"),
            request=request,
        )
        messages.success(
            request,
            "Verified indicator saved. It will now contribute to future scans of the same value.",
        )
        return redirect("intelligence:indicator_list")

    return render(
        request,
        "intelligence/indicator_form.html",
        {
            "form": form,
            "warning": (
                "Only add indicators you have independently confirmed. Verified indicators raise "
                "the risk score of every future scan that matches them."
            ),
        },
    )


@staff_required
def indicator_edit(request, pk: int):
    indicator = get_object_or_404(ThreatIndicator, pk=pk)
    form = ThreatIndicatorForm(
        request.POST or None,
        instance=indicator,
        initial={"tags_input": ", ".join(indicator.tags or [])},
    )
    if request.method == "POST" and form.is_valid():
        updated = form.save()
        log_action(
            AuditAction.CONFIG_CHANGED,
            actor=request.user,
            request=request,
            target_type="ThreatIndicator",
            target_id=updated.pk,
            description="Threat indicator updated by administrator",
            metadata={"indicator_type": updated.indicator_type},
        )
        messages.success(request, "Indicator details updated.")
        return redirect("intelligence:indicator_list")

    return render(
        request,
        "intelligence/indicator_form.html",
        {
            "form": form,
            "editing": True,
            "indicator": indicator,
            "warning": "Changes to verified indicators affect future scans that match this value.",
        },
    )


@staff_required
@require_POST
def indicator_set_status(request, pk: int):
    indicator = get_object_or_404(ThreatIndicator, pk=pk)
    decision = (request.POST.get("decision") or "").strip().lower()
    note = (request.POST.get("note") or "").strip()

    if decision not in {"verify", "reject", "expire"}:
        messages.error(request, "Unknown decision.")
        return redirect("intelligence:indicator_list")

    services.set_verification(
        indicator, admin=request.user, decision=decision, note=note, request=request
    )
    messages.success(request, f"Indicator marked as {indicator.get_verification_status_display()}.")
    return redirect(request.POST.get("next") or "intelligence:indicator_list")


@staff_required
def report_queue(request):
    status = (request.GET.get("status") or "PENDING").strip().upper()
    reports = ThreatReport.objects.select_related("reporter", "scan", "promoted_indicator")
    if status in ThreatReport.Status.values:
        reports = reports.filter(status=status)
    else:
        status = "PENDING"

    paginator = Paginator(reports.order_by("-created_at"), PAGE_SIZE)
    return render(
        request,
        "intelligence/report_queue.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "status": status,
            "statuses": ThreatReport.Status.choices,
            "pending_count": ThreatReport.objects.filter(status=ThreatReport.Status.PENDING).count(),
        },
    )


@staff_required
def report_detail(request, pk: int):
    report = get_object_or_404(ThreatReport.objects.select_related("reporter", "scan"), pk=pk)
    return render(
        request,
        "intelligence/report_detail.html",
        {
            "report": report,
            "overlaps": services.overlapping_reports(report),
            "existing_indicator": services.find_verified(report.indicator_type, report.value),
        },
    )


@staff_required
@require_POST
def report_review(request, pk: int):
    report = get_object_or_404(ThreatReport, pk=pk)
    decision = (request.POST.get("decision") or "").strip().lower()
    note = (request.POST.get("note") or "").strip()

    if decision not in {"approve", "reject"}:
        messages.error(request, "Unknown decision.")
        return redirect("intelligence:report_detail", pk=pk)

    services.review_report(
        report, admin=request.user, approve=decision == "approve", note=note, request=request
    )
    messages.success(
        request,
        "Report verified and promoted to a threat indicator."
        if decision == "approve"
        else "Report rejected.",
    )
    return redirect("intelligence:report_queue")


@staff_required
def dataset_list(request):
    form = DatasetSampleForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        sample = form.save(commit=False)
        sample.created_by = request.user
        sample.verification_status = DatasetSample.VerificationStatus.PENDING
        sample.save()
        log_action(
            AuditAction.DATASET_UPDATED,
            actor=request.user,
            request=request,
            target_type="DatasetSample",
            target_id=sample.pk,
            description="Dataset sample added",
            metadata={"input_type": sample.input_type, "label": sample.label},
        )
        messages.success(request, "Dataset sample added (pending verification).")
        return redirect("intelligence:dataset_list")

    samples = DatasetSample.objects.select_related("created_by", "verified_by")
    input_type = (request.GET.get("type") or "").strip().upper()
    label_filter = (request.GET.get("label") or "").strip().upper()
    status_filter = (request.GET.get("status") or "").strip().upper()

    if input_type in ScanType.values:
        samples = samples.filter(input_type=input_type)
    if label_filter in DatasetSample.Label.values:
        samples = samples.filter(label=label_filter)
    if status_filter in DatasetSample.VerificationStatus.values:
        samples = samples.filter(verification_status=status_filter)

    paginator = Paginator(samples.order_by("-created_at"), PAGE_SIZE)
    return render(
        request,
        "intelligence/dataset_list.html",
        {
            "page_obj": paginator.get_page(request.GET.get("page")),
            "form": form,
            "input_type": input_type,
            "label_filter": label_filter,
            "status_filter": status_filter,
            "scan_types": ScanType.choices,
            "labels": DatasetSample.Label.choices,
            "statuses": DatasetSample.VerificationStatus.choices,
            "verified_count": DatasetSample.objects.filter(
                verification_status=DatasetSample.VerificationStatus.VERIFIED
            ).count(),
        },
    )


@staff_required
@require_POST
def dataset_seed(request):
    added = services.seed_starter_dataset(admin=request.user)
    messages.success(request, f"Added {added} curated starter sample(s) to the dataset.")
    return redirect("intelligence:dataset_list")


@staff_required
@require_POST
def dataset_verify(request, pk: int):
    sample = get_object_or_404(DatasetSample, pk=pk)
    decision = (request.POST.get("decision") or "").strip().lower()
    if decision == "verify":
        sample.verification_status = DatasetSample.VerificationStatus.VERIFIED
        sample.verified_by = request.user
        sample.verified_at = timezone.now()
    elif decision == "reject":
        sample.verification_status = DatasetSample.VerificationStatus.REJECTED
    else:
        messages.error(request, "Unknown dataset action.")
        return redirect("intelligence:dataset_list")
    sample.save(update_fields=["verification_status", "verified_by", "verified_at", "updated_at"])
    log_action(
        AuditAction.DATASET_UPDATED,
        actor=request.user,
        request=request,
        target_type="DatasetSample",
        target_id=sample.pk,
        description=f"Dataset sample {decision}ed",
    )
    messages.success(request, f"Sample marked {sample.get_verification_status_display()}.")
    return redirect("intelligence:dataset_list")


@staff_required
def dataset_export_jsonl(request):
    payload = services.export_finetuning_jsonl()
    response = HttpResponse(payload, content_type="application/x-ndjson; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="aegis-verified-dataset.jsonl"'
    return response


@staff_required
def evaluation_dashboard(request):
    runs = EvaluationRun.objects.select_related("executed_by").order_by("-created_at")[:15]
    feedback_rows = ScanFeedback.objects.values("verdict").annotate(total=Count("id"))
    feedback_summary = {row["verdict"]: row["total"] for row in feedback_rows}
    recent_feedback = ScanFeedback.objects.select_related("scan", "user").order_by("-updated_at")[:10]
    return render(
        request,
        "intelligence/evaluation.html",
        {
            "runs": runs,
            "latest_run": runs[0] if runs else None,
            "verified_dataset_count": DatasetSample.objects.filter(
                verification_status=DatasetSample.VerificationStatus.VERIFIED
            ).count(),
            "feedback_summary": {
                "correct": feedback_summary.get(ScanFeedback.Verdict.CORRECT, 0),
                "incorrect": feedback_summary.get(ScanFeedback.Verdict.INCORRECT, 0),
                "unsure": feedback_summary.get(ScanFeedback.Verdict.UNSURE, 0),
            },
            "recent_feedback": recent_feedback,
        },
    )


@staff_required
@require_POST
def evaluation_run(request):
    run = services.run_detector_evaluation(executed_by=request.user)
    messages.success(
        request,
        f"Evaluation complete across {run.total_samples} verified sample(s): "
        f"Precision {run.precision:.2f}, Recall {run.recall:.2f}, F1 {run.f1_score:.2f}.",
    )
    return redirect("intelligence:evaluation")


@login_required
def threat_graph(request):
    initial = services.build_threat_graph(
        request.user,
        node_type=request.GET.get("type", ""),
        query=request.GET.get("q", ""),
    )
    return render(
        request,
        "intelligence/graph.html",
        {
            "graph_data": initial,
            "selected_type": (request.GET.get("type") or "").strip().upper(),
            "query": (request.GET.get("q") or "").strip(),
            "node_types": [
                ("SCAN", "Scans"),
                ("URL", "URLs"),
                ("DOMAIN", "Domains"),
                ("UPI", "UPI IDs"),
                ("CATEGORY", "Categories"),
                ("INDICATOR", "Verified Intel"),
            ],
        },
    )


@login_required
def threat_graph_data(request):
    payload = services.build_threat_graph(
        request.user,
        node_type=request.GET.get("type", ""),
        query=request.GET.get("q", ""),
    )
    return JsonResponse(payload)
