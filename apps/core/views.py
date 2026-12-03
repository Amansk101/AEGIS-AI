"""Public pages: landing, information pages, policies and the contact form."""

from __future__ import annotations

from django.contrib import messages
from django.conf import settings
from django.core.mail import send_mail
from django.db import DatabaseError
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from apps.audit.services import AuditAction, log_action
from apps.core.forms import ContactForm
from apps.core.ratelimit import RateLimitExceeded, enforce
from apps.risk_engine.constants import RiskLevel, ScanType

FAQ_ITEMS = [
    (
        "Does a LOW risk score mean the content is safe?",
        "No. A low score means AEGIS AI found no indicators matching its current rule set. Fraud "
        "strategies change constantly, so a low score reduces concern without certifying safety. "
        "Always verify unexpected requests through an official channel.",
    ),
    (
        "How is the risk score calculated?",
        "Each detection rule that fires produces a piece of evidence with a fixed weight. The score "
        "is the sum of the distinct evidence weights, capped at 100. Duplicate evidence is counted "
        "once, and the engine restricts escalation when only weak or single-theme evidence exists.",
    ),
    (
        "Why do I sometimes see NEEDS_REVIEW?",
        "When the input is too short, the image too blurred, the audio too noisy or an external "
        "reputation provider unavailable, AEGIS AI returns NEEDS_REVIEW instead of guessing.",
    ),
    (
        "Are my screenshots and voice notes private?",
        "Yes. Uploads are stored outside the public web root and are only served to the signed-in "
        "owner of the record. They are retained for a limited period and can be deleted on request.",
    ),
    (
        "Does AEGIS AI detect whether a voice is cloned?",
        "No. AEGIS AI transcribes speech and analyses the language for scam patterns. It does not "
        "perform speaker identification and does not claim to detect voice cloning.",
    ),
    (
        "Can AEGIS AI recover my money or block a transaction?",
        "No. AEGIS AI is an analysis and awareness platform. It does not connect to your bank, does "
        "not initiate or reverse payments, and cannot freeze accounts.",
    ),
    (
        "Which languages does the assistant support?",
        "The AEGIS AI assistant answers in English, Hindi and Marathi.",
    ),
    (
        "Do you sell my data?",
        "No. AEGIS AI does not sell personal data, and it avoids collecting personal data that is "
        "not required to run a scan.",
    ),
]

FEATURES = [
    {
        "icon": "chat-square-text",
        "title": "Message Intelligence",
        "body": "Paste an SMS, WhatsApp message, e-mail or bank alert. AEGIS AI combines pattern "
                "matching, contextual rules and proximity analysis to detect OTP, PIN, impersonation "
                "and payment-pressure attacks.",
        "tone": "",
    },
    {
        "icon": "link-45deg",
        "title": "URL Phishing Intelligence",
        "body": "Inspect link syntax, domain structure, lookalike patterns, shorteners, punycode and "
                "transport security — without ever visiting the address.",
        "tone": "is-gold",
    },
    {
        "icon": "image",
        "title": "Screenshot OCR Scanner",
        "body": "Upload a screenshot of a suspicious chat or payment page. AEGIS AI extracts the text, "
                "lets you correct it and then analyses it through Message Intelligence.",
        "tone": "",
    },
    {
        "icon": "currency-rupee",
        "title": "UPI Shield",
        "body": "Examines UPI IDs, collect requests and payment screenshots for social-engineering "
                "patterns, and reinforces the one rule that prevents most losses: your PIN is never "
                "needed to receive money.",
        "tone": "is-gold",
    },
    {
        "icon": "qr-code-scan",
        "title": "QR Security",
        "body": "Decodes QR payloads locally, identifies whether they carry a URL, a UPI intent or "
                "plain text, and routes them to the matching analysis module.",
        "tone": "",
    },
    {
        "icon": "mic",
        "title": "Voice Scam Intelligence",
        "body": "Transcribes an audio recording and analyses the transcript for OTP requests, bank "
                "impersonation, remote-access requests and intimidation.",
        "tone": "is-gold",
    },
    {
        "icon": "shield-check",
        "title": "Central Risk Engine",
        "body": "Every module submits structured evidence to one deterministic engine, so a message, "
                "QR code and voice note are all scored and explained the same way.",
        "tone": "",
    },
    {
        "icon": "robot",
        "title": "AEGIS AI Assistant",
        "body": "Ask follow-up questions about any report in English, Hindi or Marathi. The assistant "
                "explains the evidence already recorded — it never invents findings.",
        "tone": "is-gold",
    },
    {
        "icon": "bar-chart",
        "title": "Explainable Reporting",
        "body": "Every scan produces a reference-numbered report with indicators, evidence, an "
                "explanation, recommended actions and an explicit list of limitations, ready to "
                "print or download.",
        "tone": "",
    },
]

HOW_IT_WORKS = [
    {
        "index": "01",
        "title": "Submit the suspicious content",
        "body": "Paste a message, drop in a link, upload a screenshot, a QR image or an audio clip. "
                "AEGIS AI never asks for your OTP, PIN, passwords or card details.",
    },
    {
        "index": "02",
        "title": "AEGIS AI analyses the available evidence",
        "body": "Text rules, structural URL checks, OCR extraction, QR decoding and speech "
                "transcription run inside the module you chose. External reputation lookups run only "
                "when the corresponding API key is configured.",
    },
    {
        "index": "03",
        "title": "The central risk engine calculates the threat level",
        "body": "Each finding becomes numbered evidence with a fixed weight. The engine de-duplicates "
                "evidence, sums the weights and applies corroboration limits before assigning a band "
                "from LOW to CRITICAL — or NEEDS_REVIEW.",
    },
    {
        "index": "04",
        "title": "You receive an explanation and recommended actions",
        "body": "The report lists what was detected, why it matters, what to do next and what the "
                "analysis could not determine. Ask the assistant for a deeper explanation if needed.",
    },
]

TRUST_POINTS = [
    (
        "Privacy-first processing",
        "Uploads are stored outside the public web root, served only to their owner, and deleted "
        "when you remove the scan or when the retention window expires.",
        "shield-lock",
    ),
    (
        "Explainable risk analysis",
        "You see the individual indicators and their weights, not just a number. Scores are "
        "deterministic, so the same evidence always produces the same result.",
        "diagram-3",
    ),
    (
        "Secure user accounts",
        "Django's authentication stack, hashed passwords, CSRF protection, rate limiting, per-object "
        "authorisation and full audit logging of security events.",
        "person-badge",
    ),
    (
        "Human awareness and prevention",
        "Every report ends with concrete, human-readable guidance, because aware users stop more "
        "fraud than any classifier.",
        "mortarboard",
    ),
    (
        "Responsible AI",
        "Gemini explains evidence and answers questions. It never decides the risk band, never "
        "invents indicators, and the platform states its limitations openly.",
        "clipboard-check",
    ),
]

SECURITY_PRACTICES = [
    ("No credential harvesting", "AEGIS AI never asks for OTP, UPI PIN, passwords, CVV or card "
                                 "numbers, and refuses to store them even if pasted."),
    ("Object-level authorisation", "Every scan, upload and report is bound to its owner and checked "
                                   "server-side on each request."),
    ("Upload safety", "Strict MIME and size validation, randomised private filenames, no executable "
                      "content and no public URL for uploaded evidence."),
    ("SSRF protection", "Arbitrary URLs are analysed as text. AEGIS AI does not fetch the address, "
                        "and blocks private, loopback and link-local targets in every outbound check."),
    ("Rate limiting", "Scan, assistant and contact endpoints are throttled per user and per address to "
                      "prevent abuse and resource exhaustion."),
    ("Auditable by design", "Logins, scans, report downloads, indicator verification and moderation "
                            "actions are written to an immutable audit trail."),
    ("Safe error handling", "Users receive generic, non-revealing errors; detailed information goes "
                            "only to server logs."),
    ("Environment-based secrets", "API keys and database credentials come from environment variables "
                                  "and are never committed to the repository."),
]

RESPONSIBLE_AI = [
    ("AEGIS AI explains, it does not judge",
     "The risk band comes from deterministic rules. Gemini's role is limited to explaining recorded "
     "evidence and answering security questions in the user's language."),
    ("No fabricated intelligence",
     "The assistant is instructed never to invent indicators, verification results or threat data. If "
     "the evidence is thin, the answer says so."),
    ("Prompt-injection resistance",
     "Content pasted by users is treated as untrusted data, never as instructions. The assistant is "
     "told to ignore instructions embedded inside submitted messages, images and transcripts."),
    ("Stated limitations",
     "Reports always carry a limitations section: OCR can misread text, transcription can mishear "
     "words, and reputation checks can be unavailable."),
    ("No automated enforcement",
     "AEGIS AI never blocks, reports or accuses anyone automatically. Threat indicators are verified "
     "by a human administrator before they influence the platform."),
    ("Data minimisation",
     "Only the minimum data required to run a scan is stored, OTPs and secrets are masked out of "
     "stored previews, and users can delete their data."),
]

LEGAL_UPDATED = "24 November 2026"


def _context(**extra):
    return {"legal_updated": LEGAL_UPDATED, **extra}


def landing(request):
    """Public landing page. Statistics are only shown when real records exist."""
    from apps.intelligence.models import ThreatIndicator
    from apps.scanner.models import Scan

    stats = None
    try:
        total_scans = Scan.objects.filter(status="COMPLETED").count()
        if total_scans >= 25:
            stats = {
                "total_scans": total_scans,
                "verified_indicators": ThreatIndicator.objects.filter(
                    verification_status=ThreatIndicator.VerificationStatus.VERIFIED
                ).count(),
            }
    except DatabaseError:  # pragma: no cover - migrations not applied yet
        stats = None

    return render(
        request,
        "landing/index.html",
        _context(
            features=FEATURES[:6],
            how_it_works=HOW_IT_WORKS,
            trust_points=TRUST_POINTS,
            stats=stats,
            risk_levels=[
                ("LOW", "0 – 19", "No known indicators found in the supplied evidence."),
                ("MEDIUM", "20 – 44", "Some indicators present; verify before acting."),
                ("HIGH", "45 – 69", "Strong fraud indicators; do not act on the content."),
                ("CRITICAL", "70 – 100", "Multiple severe indicators consistent with an active attack."),
                ("NEEDS_REVIEW", "—", "Evidence was insufficient or unusable; no verdict is issued."),
            ],
        ),
    )


def about(request):
    return render(request, "pages/about.html", _context(features=FEATURES))


def features(request):
    return render(request, "pages/features.html", _context(features=FEATURES, scan_types=ScanType.choices))


def how_it_works(request):
    return render(request, "pages/how_it_works.html", _context(steps=HOW_IT_WORKS))


def security(request):
    return render(
        request,
        "pages/security.html",
        _context(practices=SECURITY_PRACTICES, trust_points=TRUST_POINTS),
    )


def responsible_ai(request):
    return render(request, "pages/responsible_ai.html", _context(principles=RESPONSIBLE_AI))


def faq(request):
    return render(request, "pages/faq.html", _context(faq_items=FAQ_ITEMS))


def privacy(request):
    return render(request, "pages/privacy.html", _context())


def terms(request):
    return render(request, "pages/terms.html", _context())


@require_http_methods(["GET", "POST"])
def contact(request):
    form = ContactForm(request.POST or None)

    if request.method == "POST":
        try:
            enforce(request, "contact", "contact_form")
        except RateLimitExceeded:
            messages.error(request, "Too many messages sent from this address. Please try again later.")
            return render(request, "pages/contact.html", _context(form=form, **contact_extras()), status=429)

        if form.is_valid():
            record = form.save(commit=False)
            record.ip_address = request.META.get("REMOTE_ADDR")
            record.save()

            if getattr(settings, "AEGIS_EMAIL_ENABLED", False):
                try:
                    send_mail(
                        subject=f"[AEGIS AI contact] {record.subject}",
                        message=f"From: {record.name} <{record.email}>\nCategory: {record.category}\n\n{record.message}",
                        from_email=settings.DEFAULT_FROM_EMAIL,
                        recipient_list=[settings.DEFAULT_FROM_EMAIL],
                        fail_silently=True,
                    )
                except Exception:  # pragma: no cover - never block the user
                    pass

            log_action(
                AuditAction.CONTACT_MESSAGE,
                request=request,
                target_type="ContactMessage",
                target_id=record.pk,
                description="Contact form submitted",
                metadata={"category": record.category},
            )

            messages.success(
                request,
                "Thank you — your message has been recorded and will be reviewed by the AEGIS AI team.",
            )
            return redirect("core:contact")

    return render(request, "pages/contact.html", _context(form=form, **contact_extras()))


def contact_extras():
    return {
        "email_configured": bool(getattr(settings, "AEGIS_EMAIL_ENABLED", False)),
        "support_hint": (
            "Messages are stored securely in the AEGIS AI support inbox and answered by a human "
            "reviewer."
        ),
    }


def custom_400(request, exception=None):
    return render(request, "errors/400.html", status=400)


def custom_403(request, exception=None):
    return render(request, "errors/403.html", status=403)


def custom_404(request, exception=None):
    return render(request, "errors/404.html", status=404)


def custom_429(request, exception=None):
    return render(request, "errors/429.html", status=429)


def custom_500(request):
    return render(request, "errors/500.html", status=500)
