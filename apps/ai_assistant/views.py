"""AI assistant views.

Every conversation belongs to one user and is rate-limited. When Gemini is not
configured the pages still work and explain that the assistant is unavailable,
rather than appearing broken.
"""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.audit.services import AuditAction, log_action
from apps.core.ratelimit import RateLimitExceeded, enforce
from apps.scanner.models import Scan

from . import gemini, services
from .models import ChatSession

MAX_QUESTION_CHARS = services.MAX_MESSAGE_CHARS


def _get_session(request, pk: int) -> ChatSession:
    session = get_object_or_404(ChatSession, pk=pk)
    if session.user_id != request.user.pk and not request.user.is_staff:
        raise PermissionDenied("You do not have access to this conversation.")
    return session


def _scan_from_request(request):
    """Optionally attach an owned scan via ``?scan=<reference_id>`` or POST."""
    reference = (request.GET.get("scan") or request.POST.get("scan") or "").strip()
    if not reference:
        return None
    scan = Scan.objects.filter(reference_id=reference).select_related("result").first()
    if scan and (scan.user_id == request.user.pk or request.user.is_staff):
        return scan
    return None


def _rate_limited(request) -> bool:
    try:
        enforce(request, "assistant", "assistant_message")
        return False
    except RateLimitExceeded as exc:
        log_action(
            AuditAction.RATE_LIMITED,
            request=request,
            description="Assistant rate limit triggered",
            metadata={"retry_after": exc.retry_after},
        )
        messages.error(
            request,
            f"You've reached the assistant limit for now. Please try again in about "
            f"{max(1, exc.retry_after // 60)} minute(s).",
        )
        return True


@login_required
def home(request):
    scan = _scan_from_request(request)
    profile = getattr(request.user, "profile", None)
    default_lang = (getattr(profile, "preferred_language", "") or "en").lower()
    if default_lang not in services.SUPPORTED_LANGUAGES:
        default_lang = "en"

    if request.method == "POST":
        if _rate_limited(request):
            return redirect("ai_assistant:home")

        question = (request.POST.get("message") or "").strip()[:MAX_QUESTION_CHARS]
        if len(question) < 3:
            messages.error(request, "Please type a question first.")
            return redirect("ai_assistant:home")

        session = services.create_session(
            request.user,
            language=request.POST.get("language") or default_lang,
            scan=scan,
            title=question[:80],
        )
        services.post_message(session, question, user=request.user)
        return redirect("ai_assistant:session", pk=session.pk)

    return render(
        request,
        "ai_assistant/home.html",
        {
            "scan": scan,
            "languages": services.SUPPORTED_LANGUAGES,
            "default_language": default_lang,
            "configured": gemini.is_configured(),
            "suggestions": [
                "Explain this scan.",
                "Why is this suspicious?",
                "What should I do next?",
                "How can I protect my UPI?",
                "How do I report this fraud?",
                "Explain this in simple Hindi.",
                "Explain this in Marathi.",
            ],
        },
    )


@login_required
def sessions(request):
    return render(
        request,
        "ai_assistant/sessions.html",
        {
            "sessions": services.sessions_for(request.user),
            "configured": gemini.is_configured(),
        },
    )


@login_required
def session_detail(request, pk: int):
    session = _get_session(request, pk)

    if request.method == "POST":
        if _rate_limited(request):
            return redirect("ai_assistant:session", pk=session.pk)

        question = (request.POST.get("message") or "").strip()[:MAX_QUESTION_CHARS]
        if len(question) < 3:
            messages.error(request, "Please type a question first.")
        else:
            services.post_message(session, question, user=request.user)
        return redirect("ai_assistant:session", pk=session.pk)

    return render(
        request,
        "ai_assistant/session.html",
        {
            "session": session,
            "chat_messages": session.recent_messages(limit=40),
            "configured": gemini.is_configured(),
        },
    )


@login_required
@require_POST
def archive(request, pk: int):
    session = _get_session(request, pk)
    services.archive_session(session)
    messages.success(request, "Conversation archived.")
    return redirect("ai_assistant:sessions")


@login_required
@require_POST
def delete(request, pk: int):
    session = _get_session(request, pk)
    session.delete()
    messages.success(request, "Conversation deleted.")
    return redirect("ai_assistant:sessions")
