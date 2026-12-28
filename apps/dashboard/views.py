"""User dashboard, administrator overview, analytics and configuration views."""

from __future__ import annotations

import datetime as dt
from collections import OrderedDict

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required, user_passes_test
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from apps.accounts.models import Profile
from apps.audit.models import AuditLog
from apps.audit.services import AuditAction, log_action
from apps.intelligence.models import DatasetSample, ThreatIndicator, ThreatReport
from apps.notifications.services import notify_security_event
from apps.risk_engine.constants import IndicatorCategory, RiskLevel, ScanType
from apps.scanner.models import Evidence, Scan, ScanFeedback, ScanResult

User = get_user_model()

CHART_PALETTE = {
    RiskLevel.LOW: "#22C55E",
    RiskLevel.MEDIUM: "#F59E0B",
    RiskLevel.HIGH: "#FB923C",
    RiskLevel.CRITICAL: "#EF4444",
    RiskLevel.NEEDS_REVIEW: "#94A3B8",
}
LEVEL_ORDER = [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.NEEDS_REVIEW]

staff_required = user_passes_test(
    lambda user: bool(user.is_authenticated and user.is_staff),
    login_url="accounts:login",
)


def _levels_payload(counter: dict) -> dict:
    labels = [dict(RiskLevel.choices)[level] for level in LEVEL_ORDER]
    return {
        "labels": labels,
        "values": [counter.get(level, 0) for level in LEVEL_ORDER],
        "colors": [CHART_PALETTE[level] for level in LEVEL_ORDER],
    }


def _trend_payload(queryset, days: int = 14) -> dict:
    today = timezone.localdate()
    start = today - dt.timedelta(days=days - 1)
    buckets = OrderedDict()
    for offset in range(days):
        buckets[start + dt.timedelta(days=offset)] = 0

    rows = (
        queryset.filter(created_at__date__gte=start)
        .values_list("created_at__date", flat=True)
    )
    for day in rows:
        if day in buckets:
            buckets[day] += 1

    return {
        "labels": [day.strftime("%d %b") for day in buckets],
        "values": list(buckets.values()),
    }


def _type_payload(queryset) -> dict:
    rows = queryset.values("scan_type").annotate(total=Count("id"))
    totals = {row["scan_type"]: row["total"] for row in rows}
    labels = []
    values = []
    for value, label in ScanType.choices:
        labels.append(label)
        values.append(totals.get(value, 0))
    return {"labels": labels, "values": values}


def _category_payload(evidence_qs, limit: int = 8) -> dict:
    rows = (
        evidence_qs.values("category")
        .annotate(total=Count("id"))
        .order_by("-total")[:limit]
    )
    choices_map = dict(IndicatorCategory.choices)
    return {
        "labels": [choices_map.get(row["category"], row["category"]) for row in rows],
        "values": [row["total"] for row in rows],
    }


# --------------------------------------------------------------------------- #
@login_required
def home(request):
    scans = Scan.objects.filter(user=request.user).select_related("result")
    level_counts: dict[str, int] = {}
    rows = (
        ScanResult.objects.filter(scan__user=request.user)
        .values("risk_level")
        .annotate(total=Count("pk"))
    )
    for row in rows:
        level_counts[row["risk_level"]] = row["total"]

    total = scans.count()
    low_count = level_counts.get(RiskLevel.LOW, 0)
    medium_count = level_counts.get(RiskLevel.MEDIUM, 0)
    high_only_count = level_counts.get(RiskLevel.HIGH, 0)
    critical_count = level_counts.get(RiskLevel.CRITICAL, 0)
    high_risk = high_only_count + critical_count
    safe_urls = ScanResult.objects.filter(
        scan__user=request.user,
        scan__scan_type=ScanType.URL,
        risk_level=RiskLevel.LOW,
    ).count()

    return render(
        request,
        "dashboard/home.html",
        {
            "total_scans": total,
            "low_count": low_count,
            "medium_count": medium_count,
            "high_only_count": high_only_count,
            "critical_count": critical_count,
            "high_risk_count": high_risk,
            "safe_url_count": safe_urls,
            "review_count": level_counts.get(RiskLevel.NEEDS_REVIEW, 0),
            "recent_scans": scans.order_by("-created_at")[:6],
            "level_chart": _levels_payload(level_counts),
            "trend_chart": _trend_payload(scans),
            "type_chart": _type_payload(scans),
            "category_chart": _category_payload(Evidence.objects.filter(result__scan__user=request.user)),
            "has_data": bool(total),
        },
    )


# --------------------------------------------------------------------------- #
@staff_required
def staff_home(request):
    scans = Scan.objects.all()
    today = timezone.localdate()

    level_counts: dict[str, int] = {}
    for row in ScanResult.objects.values("risk_level").annotate(total=Count("pk")):
        level_counts[row["risk_level"]] = row["total"]

    stats = {
        "total_users": User.objects.count(),
        "active_users": User.objects.filter(is_active=True).count(),
        "suspended_users": Profile.objects.filter(is_suspended=True).count(),
        "total_scans": scans.count(),
        "scans_today": scans.filter(created_at__date=today).count(),
        "high_risk": sum(level_counts.get(level, 0) for level in (RiskLevel.HIGH, RiskLevel.CRITICAL)),
        "pending_reports": ThreatReport.objects.filter(status=ThreatReport.Status.PENDING).count(),
        "verified_indicators": ThreatIndicator.objects.filter(
            verification_status=ThreatIndicator.VerificationStatus.VERIFIED
        ).count(),
    }

    return render(
        request,
        "dashboard/staff_home.html",
        {
            "stats": stats,
            "level_chart": _levels_payload(level_counts),
            "trend_chart": _trend_payload(scans),
            "type_chart": _type_payload(scans),
            "recent_scans": scans.select_related("user", "result").order_by("-created_at")[:8],
            "recent_reports": ThreatReport.objects.select_related("reporter")
            .order_by("-created_at")[:5],
            "recent_audit": AuditLog.objects.select_related("actor").order_by("-created_at")[:6],
            "feedback_count": ScanFeedback.objects.count(),
            "dataset_verified_count": DatasetSample.objects.filter(
                verification_status=DatasetSample.VerificationStatus.VERIFIED
            ).count(),
        },
    )


@staff_required
def staff_analytics(request):
    scans = Scan.objects.all()
    days = 30
    level_counts: dict[str, int] = {}
    for row in ScanResult.objects.values("risk_level").annotate(total=Count("pk")):
        level_counts[row["risk_level"]] = row["total"]

    indicators = (
        ThreatIndicator.objects.values("indicator_type")
        .annotate(total=Count("id"))
        .order_by("-total")
    )
    indicator_chart = {
        "labels": [dict(ThreatIndicator.IndicatorType.choices).get(row["indicator_type"], row["indicator_type"])
                   for row in indicators],
        "values": [row["total"] for row in indicators],
    }

    type_breakdown = []
    for value, label in ScanType.choices:
        subset = scans.filter(scan_type=value)
        counts = {
            row["risk_level"]: row["total"]
            for row in ScanResult.objects.filter(scan__scan_type=value)
            .values("risk_level")
            .annotate(total=Count("pk"))
        }
        type_breakdown.append(
            {
                "label": label,
                "total": subset.count(),
                "high": counts.get(RiskLevel.HIGH, 0) + counts.get(RiskLevel.CRITICAL, 0),
                "review": counts.get(RiskLevel.NEEDS_REVIEW, 0),
            }
        )

    return render(
        request,
        "dashboard/staff_analytics.html",
        {
            "level_chart": _levels_payload(level_counts),
            "trend_chart": _trend_payload(scans, days=days),
            "type_chart": _type_payload(scans),
            "indicator_chart": indicator_chart,
            "category_chart": _category_payload(Evidence.objects.all()),
            "type_breakdown": type_breakdown,
            "meta": {"trend_days": days, "generated_at": timezone.now()},
        },
    )


@staff_required
def staff_users(request):
    query = (request.GET.get("q") or "").strip()
    status = (request.GET.get("status") or "").strip().lower()

    users = User.objects.select_related("profile").annotate(
        scan_count=Count("scans", distinct=True)
    ).order_by("-date_joined")
    if query:
        users = users.filter(
            Q(username__icontains=query) | Q(email__icontains=query)
        )
    if status == "suspended":
        users = users.filter(profile__is_suspended=True)
    elif status == "staff":
        users = users.filter(is_staff=True)
    elif status == "active":
        users = users.filter(is_active=True, profile__is_suspended=False)

    paginator = Paginator(users, 20)
    page = paginator.get_page(request.GET.get("page"))

    return render(
        request,
        "dashboard/staff_users.html",
        {"page_obj": page, "query": query, "status": status},
    )


@staff_required
def staff_user_action(request, user_id: int):
    if request.method != "POST":
        return redirect("dashboard:staff_users")

    target = get_object_or_404(User, pk=user_id)
    action = (request.POST.get("action") or "").strip()

    if target == request.user:
        messages.error(request, "You cannot moderate your own account from this screen.")
        return redirect("dashboard:staff_users")

    profile = getattr(target, "profile", None) or Profile.objects.get_or_create(user=target)[0]
    reason = (request.POST.get("reason") or "").strip()[:280]

    if action == "suspend":
        profile.suspend(reason or "Suspended by an administrator")
        target.is_active = False
        target.save(update_fields=["is_active"])
        log_action(
            AuditAction.USER_SUSPENDED,
            request=request,
            target_type="User",
            target_id=target.pk,
            description=f"Suspended account {target.get_username()}",
            metadata={"reason": reason},
            severity="WARNING",
        )
        messages.success(request, f"{target.get_username()} has been suspended.")
    elif action == "reactivate":
        profile.reactivate()
        target.is_active = True
        target.save(update_fields=["is_active"])
        log_action(
            AuditAction.USER_REACTIVATED,
            request=request,
            target_type="User",
            target_id=target.pk,
            description=f"Reactivated account {target.get_username()}",
        )
        messages.success(request, f"{target.get_username()} has been reactivated.")
        try:
            notify_security_event(
                target,
                "Your AEGIS AI account has been reactivated",
                "An administrator restored access to your account.",
                kind="SUCCESS",
            )
        except Exception:  # pragma: no cover
            pass
    else:
        messages.error(request, "Unknown moderation action.")

    return redirect("dashboard:staff_users")


@staff_required
def staff_config(request):
    """Read-only view of the platform's configuration state.

    Nothing here is a secret value: only whether a capability is available, so
    administrators can see what the deployment can actually do.
    """
    capabilities = [
        {"label": "Gemini AI assistant", "enabled": bool(settings.GEMINI_API_KEY),
         "detail": settings.GEMINI_MODEL if settings.GEMINI_API_KEY else "No GEMINI_API_KEY configured"},
        {"label": "Outbound e-mail", "enabled": bool(settings.AEGIS_EMAIL_ENABLED),
         "detail": settings.EMAIL_HOST or "No SMTP host configured"},
        {"label": "Google Safe Browsing", "enabled": bool(settings.GOOGLE_SAFE_BROWSING_API_KEY),
         "detail": "Configured" if settings.GOOGLE_SAFE_BROWSING_API_KEY else "Not configured"},
        {"label": "VirusTotal reputation", "enabled": bool(settings.VIRUSTOTAL_API_KEY),
         "detail": "Configured" if settings.VIRUSTOTAL_API_KEY else "Not configured"},
        {"label": "Speech-to-text", "enabled": bool(settings.WHISPER_ENABLED),
         "detail": f"Model: {settings.WHISPER_MODEL_SIZE}"},
        {"label": "OCR engine", "enabled": True, "detail": f"Preferred: {settings.OCR_ENGINE}"},
        {"label": "PostgreSQL", "enabled": "postgresql" in settings.DATABASES["default"]["ENGINE"],
         "detail": settings.DATABASES["default"]["ENGINE"].rsplit(".", 1)[-1]},
    ]

    return render(
        request,
        "dashboard/staff_config.html",
        {
            "capabilities": capabilities,
            "thresholds": settings.RISK_THRESHOLDS,
            "rate_limits": settings.RATE_LIMITS,
            "retention_days": settings.AEGIS_UPLOAD_RETENTION_DAYS,
            "debug": settings.DEBUG,
            "engine_version": "aegis-risk-engine/1.0",
            "max_upload": {
                "image_mb": settings.MAX_IMAGE_UPLOAD_SIZE // (1024 * 1024),
                "audio_mb": settings.MAX_AUDIO_UPLOAD_SIZE // (1024 * 1024),
            },
        },
    )


# --------------------------------------------------------------------------- #
# AI Training Center (delegates to apps.ml — staff-only views there)
# --------------------------------------------------------------------------- #
def ml_training_center(request):
    from apps.ml.views import training_center

    return training_center(request)


def ml_datasets(request):
    from apps.ml.views import dataset_list

    return dataset_list(request)


def ml_models(request):
    from apps.ml.views import model_list

    return model_list(request)


def ml_evaluation(request):
    from apps.ml.views import model_evaluation

    return model_evaluation(request)
