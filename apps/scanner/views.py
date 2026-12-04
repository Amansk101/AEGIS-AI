"""Scanner views.

All scanner endpoints require authentication so that every submission is bound
to an accountable owner, rate-limited per user and audit-logged. Private
uploads are streamed only to their owner (or to staff).
"""

from __future__ import annotations

import mimetypes
import os
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from apps.ai_assistant import gemini
from apps.ai_assistant import services as assistant_services
from apps.audit.services import AuditAction, log_action
from apps.core.ratelimit import RateLimitExceeded, enforce
from apps.risk_engine.constants import RiskLevel, ScanType

from . import services
from .forms import (
    CorrectionForm,
    MessageScanForm,
    QRScanForm,
    ScanFeedbackForm,
    ScreenshotScanForm,
    UPIScanForm,
    URLScanForm,
    VoiceScanForm,
)
from .models import Scan, ScanFeedback, UploadedFile

PAGE_SIZE = 12


SCANNER_CARDS = [
    {"scan_type": ScanType.MESSAGE, "url_name": "scanner:message", "icon": "chat-square-text",
     "title": "Message Intelligence", "body": "SMS, WhatsApp, e-mail, bank alerts and chat messages."},
    {"scan_type": ScanType.URL, "url_name": "scanner:url", "icon": "link-45deg",
     "title": "URL Phishing Intelligence", "body": "Link structure, lookalike domains and transport security."},
    {"scan_type": ScanType.SCREENSHOT, "url_name": "scanner:screenshot", "icon": "image",
     "title": "Screenshot OCR Scanner", "body": "Read text from a screenshot and analyse it."},
    {"scan_type": ScanType.UPI, "url_name": "scanner:upi", "icon": "currency-rupee",
     "title": "UPI Shield", "body": "UPI IDs, collect requests and payment pressure."},
    {"scan_type": ScanType.QR, "url_name": "scanner:qr", "icon": "qr-code-scan",
     "title": "QR Code Security", "body": "Decode a QR code and classify its payload."},
    {"scan_type": ScanType.VOICE, "url_name": "scanner:voice", "icon": "mic",
     "title": "Voice Scam Intelligence", "body": "Transcribe a recording and analyse the language."},
]


def _check_rate_limit(request):
    try:
        enforce(request, "scanner", "scanner_submit")
        return None
    except RateLimitExceeded as exc:
        log_action(
            AuditAction.RATE_LIMITED,
            request=request,
            description="Scanner rate limit triggered",
            metadata={"retry_after": exc.retry_after},
        )
        return exc


def _rate_limited_response(request, exc, template: str, context: dict):
    messages.error(
        request,
        f"You have reached the scan limit for now. Please try again in about "
        f"{max(1, exc.retry_after // 60)} minute(s).",
    )
    context["rate_limited"] = True
    return render(request, template, context, status=429)


# --------------------------------------------------------------------------- #
@login_required
def centre(request):
    recent = (
        Scan.objects.filter(user=request.user)
        .select_related("result")
        .order_by("-created_at")[:5]
    )
    return render(
        request,
        "scanner/centre.html",
        {"scanner_cards": SCANNER_CARDS, "recent_scans": recent},
    )


@login_required
def history(request):
    scans = Scan.objects.filter(user=request.user).select_related("result")
    scan_type = (request.GET.get("type") or "").strip().upper()
    risk_level = (request.GET.get("risk") or "").strip().upper()
    query = (request.GET.get("q") or "").strip()

    if scan_type in ScanType.values:
        scans = scans.filter(scan_type=scan_type)
    else:
        scan_type = ""

    if risk_level in RiskLevel.values:
        scans = scans.filter(result__risk_level=risk_level)
    else:
        risk_level = ""

    if query:
        scans = scans.filter(
            Q(reference_id__icontains=query)
            | Q(label__icontains=query)
            | Q(input_preview__icontains=query)
        )

    paginator = Paginator(scans.order_by("-created_at"), PAGE_SIZE)
    page = paginator.get_page(request.GET.get("page"))
    return render(
        request,
        "scanner/history.html",
        {
            "page_obj": page,
            "scan_type": scan_type,
            "scan_types": ScanType.choices,
            "risk_level": risk_level,
            "risk_levels": RiskLevel.choices,
            "query": query,
        },
    )


def _handle_scan(request, *, form_class, template, runner, context_extra=None):
    form = form_class(request.POST or None, request.FILES or None)
    context = {
        "form": form,
        "scan_type": template.split("/")[-1].replace(".html", ""),
        **(context_extra or {}),
    }

    if request.method == "POST":
        limited = _check_rate_limit(request)
        if limited:
            return _rate_limited_response(request, limited, template, context)

        if form.is_valid():
            try:
                scan = runner(form)
            except Exception:  # pragma: no cover - surfaced as a user-facing error
                messages.error(
                    request,
                    "AEGIS AI could not complete this analysis. Please try again, and if the "
                    "problem continues, contact support.",
                )
                return render(request, template, context, status=500)
            messages.success(request, f"Scan complete — reference {scan.reference_id}.")
            return redirect("scanner:result", reference_id=scan.reference_id)

    return render(request, template, context)


def _label(form) -> str:
    return (form.cleaned_data.get("label") or "").strip()


@login_required
def message_scan(request):
    return _handle_scan(
        request,
        form_class=MessageScanForm,
        template="scanner/message.html",
        runner=lambda form: services.run_message_scan(
            request.user, form.cleaned_data["text"], label=_label(form)
        ),
    )


@login_required
def url_scan(request):
    return _handle_scan(
        request,
        form_class=URLScanForm,
        template="scanner/url.html",
        runner=lambda form: services.run_url_scan(
            request.user, form.cleaned_data["url"], label=_label(form)
        ),
    )


@login_required
def upi_scan(request):
    return _handle_scan(
        request,
        form_class=UPIScanForm,
        template="scanner/upi.html",
        runner=lambda form: services.run_upi_scan(
            request.user,
            upi_id=(form.cleaned_data.get("upi_id") or "").strip(),
            context=(form.cleaned_data.get("context") or "").strip(),
            label=_label(form),
        ),
        context_extra={"upi_tips": UPI_TIPS},
    )


@login_required
def screenshot_scan(request):
    return _handle_scan(
        request,
        form_class=ScreenshotScanForm,
        template="scanner/screenshot.html",
        runner=lambda form: services.run_screenshot_scan(
            request.user, form.cleaned_data["image"], label=_label(form)
        ),
    )


@login_required
def qr_scan(request):
    return _handle_scan(
        request,
        form_class=QRScanForm,
        template="scanner/qr.html",
        runner=lambda form: services.run_qr_scan(
            request.user, form.cleaned_data["image"], label=_label(form)
        ),
    )


@login_required
def voice_scan(request):
    return _handle_scan(
        request,
        form_class=VoiceScanForm,
        template="scanner/voice.html",
        runner=lambda form: services.run_voice_scan(
            request.user, form.cleaned_data["audio"], label=_label(form)
        ),
    )


# --------------------------------------------------------------------------- #
def get_scan_for(request, reference_id: str) -> Scan:
    scan = get_object_or_404(Scan, reference_id=reference_id)
    if scan.user_id != request.user.pk and not request.user.is_staff:
        raise PermissionDenied("You do not have access to this report.")
    return scan


@login_required
def result(request, reference_id: str):
    scan = get_scan_for(request, reference_id)
    scan_result = getattr(scan, "result", None)
    if scan_result is None:
        messages.info(request, "This scan has not produced a result yet.")
        return redirect("scanner:history")

    log_action(
        AuditAction.REPORT_VIEWED,
        request=request,
        target_type="Scan",
        target_id=scan.reference_id,
        description="Report viewed",
    )

    meta = scan_result.metadata or {}
    correction_form = CorrectionForm(
        initial={"text": meta.get("extracted_text") or meta.get("transcript") or scan.input_preview}
    )
    existing_feedback = ScanFeedback.objects.filter(scan=scan, user=request.user).first()
    feedback_form = ScanFeedbackForm(
        initial={
            "verdict": existing_feedback.verdict if existing_feedback else "",
            "note": existing_feedback.note if existing_feedback else "",
        }
    )
    return render(
        request,
        "scanner/result.html",
        {
            "scan": scan,
            "result": scan_result,
            "evidence_items": scan_result.evidence_items.all(),
            "correction_form": correction_form,
            "feedback_form": feedback_form,
            "existing_feedback": existing_feedback,
            "rogue_trace": meta.get("rogue_trace"),
            "url_breakdown": meta.get("url_breakdown"),
            "upi_breakdown": {
                k: meta[k]
                for k in ("upi_id", "upi_handle", "upi_provider", "upi_payee", "upi_payee_name", "upi_amount", "upi_note")
                if meta.get(k)
            },
            "qr_payload": meta.get("qr_payload", ""),
            "ml_prediction": meta.get("ml_prediction"),
            "gemini_configured": gemini.is_configured(),
            "can_correct": scan.scan_type in {ScanType.SCREENSHOT, ScanType.VOICE},
            "severity_order": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        },
    )


@login_required
@require_http_methods(["POST"])
def submit_feedback(request, reference_id: str):
    scan = get_scan_for(request, reference_id)
    form = ScanFeedbackForm(request.POST)
    if form.is_valid():
        services.record_feedback(
            request.user,
            scan,
            form.cleaned_data["verdict"],
            form.cleaned_data.get("note", ""),
        )
        messages.success(
            request,
            "Thank you — your detection feedback was saved for human review and evaluation.",
        )
    else:
        messages.error(request, "Could not save feedback. Please select a valid option.")
    return redirect("scanner:result", reference_id=scan.reference_id)


@login_required
@require_http_methods(["POST"])
def explain_scan(request, reference_id: str):
    scan = get_scan_for(request, reference_id)
    try:
        enforce(request, "assistant", "assistant_message")
    except RateLimitExceeded:
        messages.error(request, "Assistant rate limit reached. Please try again shortly.")
        return redirect("scanner:result", reference_id=scan.reference_id)

    profile = getattr(request.user, "profile", None)
    lang = (request.POST.get("language") or getattr(profile, "preferred_language", "") or "en").lower()
    ok, msg = assistant_services.generate_scan_narrative(scan, language=lang, user=request.user)
    if ok:
        messages.success(request, "AI explanation generated from the deterministic evidence.")
    else:
        messages.info(request, msg)
    return redirect("scanner:result", reference_id=scan.reference_id)


@login_required
@require_http_methods(["POST"])
def reanalyse(request, reference_id: str):
    scan = get_scan_for(request, reference_id)
    limited = _check_rate_limit(request)
    if limited:
        messages.error(request, "Too many requests. Please try again shortly.")
        return redirect("scanner:result", reference_id=scan.reference_id)

    form = CorrectionForm(request.POST)
    if form.is_valid():
        services.reanalyse_scan(request.user, scan, form.cleaned_data["text"])
        messages.success(request, "AEGIS AI has re-analysed this scan using your corrected text.")
    else:
        messages.error(request, "The corrected text was not valid. Please check and try again.")
    return redirect("scanner:result", reference_id=scan.reference_id)


@login_required
@require_http_methods(["POST"])
def delete_scan(request, reference_id: str):
    scan = get_scan_for(request, reference_id)
    reference = scan.reference_id
    services.delete_scan(request.user, scan)
    messages.success(request, f"Scan {reference} and its uploaded files were deleted.")
    return redirect("scanner:history")


@login_required
def serve_upload(request, pk: int):
    stored = get_object_or_404(UploadedFile, pk=pk)
    if stored.user_id != request.user.pk and not request.user.is_staff:
        raise PermissionDenied("You do not have access to this file.")
    if not stored.file:
        raise Http404("File not found.")

    log_action(
        AuditAction.REPORT_DOWNLOADED,
        request=request,
        target_type="UploadedFile",
        target_id=stored.pk,
        description="Private upload accessed",
    )

    safe_name = os.path.basename(stored.original_name or "evidence")
    safe_name = re.sub(r'[^A-Za-z0-9._\- ]', "_", safe_name)[:120] or "evidence"
    content_type, _ = mimetypes.guess_type(safe_name or stored.file.name)
    response = FileResponse(stored.file.open("rb"), content_type=content_type or "application/octet-stream")
    disposition = "inline" if (stored.content_type or "").startswith("image/") else "attachment"
    response["Content-Disposition"] = f'{disposition}; filename="{safe_name}"'
    response["Cache-Control"] = "private, no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response


UPI_TIPS = [
    "A UPI PIN is only ever needed to send money — never to receive it.",
    "A “collect request” moves money out of your account. Decline requests you did not initiate.",
    "Check the payee name inside your payment app before approving anything.",
    "No bank, wallet or government office will ask for your UPI PIN over a call or message.",
]


def scan_status_api(request, reference_id: str):
    """Small JSON endpoint used by the UI to poll a scan (owner only)."""
    if not request.user.is_authenticated:
        return JsonResponse({"error": "authentication required"}, status=403)
    scan = get_object_or_404(Scan, reference_id=reference_id)
    if scan.user_id != request.user.pk and not request.user.is_staff:
        return JsonResponse({"error": "forbidden"}, status=403)
    scan_result = getattr(scan, "result", None)
    return JsonResponse(
        {
            "reference_id": scan.reference_id,
            "status": scan.status,
            "risk_level": scan_result.risk_level if scan_result else "",
            "risk_score": scan_result.risk_score if scan_result else 0,
        }
    )
