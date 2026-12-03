"""Tests for the Gemini explanation layer.

The assistant must never ask for credentials, never invent findings, and must
degrade gracefully when Gemini is not configured.
"""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.audit.models import AuditAction, AuditLog
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan, ScanResult, ScanStatus

from . import services
from .models import ChatMessage, ChatRole, ChatSession

User = get_user_model()


def make_user(username: str):
    return User.objects.create_user(username=username, password="AegisStr0ng!Pass")


def make_scan(user, *, level: str = RiskLevel.HIGH, score: int = 60):
    scan = Scan.objects.create(user=user, scan_type=ScanType.MESSAGE, status=ScanStatus.COMPLETED)
    ScanResult.objects.create(
        scan=scan,
        risk_score=score,
        risk_level=level,
        confidence=0.72,
        summary="OTP request detected",
        explanation="The message asks for an OTP.",
        indicators=[{"severity": "HIGH", "label": "OTP request", "detail": "Asks the reader to share an OTP."}],
        recommendations=["Do not share the OTP."],
        limitations=["Analysis covers the supplied text only."],
    )
    return scan


class GuardrailTests(TestCase):
    def test_secret_request_is_detected(self):
        self.assertTrue(services.contains_secret_request("Please share your OTP to continue."))
        self.assertTrue(services.contains_secret_request("Kindly provide your UPI PIN"))
        self.assertTrue(services.contains_secret_request("Enter your password now"))

    def test_benign_text_is_not_flagged(self):
        self.assertFalse(
            services.contains_secret_request(
                "The report shows several fraud indicators, so verify the request through an "
                "official channel before acting."
            )
        )

    def test_guardrail_fails_closed_on_advice_like_wording(self):
        # The pattern is deliberately conservative: even well-meant wording that
        # names a credential alongside a request verb is treated as unsafe.
        self.assertTrue(
            services.contains_secret_request("Never share your OTP with anyone, even if asked.")
        )

    def test_sanitise_reply_replaces_offending_answer(self):
        text, note = services.sanitise_reply("Sure, send me your OTP to verify your account.")
        self.assertEqual(text, services.SAFE_REFUSAL)
        self.assertTrue(note)

    def test_sanitise_reply_passes_clean_answer(self):
        text, note = services.sanitise_reply("The engine found one high-severity indicator.")
        self.assertEqual(text, "The engine found one high-severity indicator.")
        self.assertEqual(note, "")


class ReportContextTests(TestCase):
    def setUp(self):
        self.user = make_user("assistant-user")

    def test_context_includes_score_and_indicators(self):
        scan = make_scan(self.user)
        context = services.build_report_context(scan)
        self.assertIn(scan.reference_id, context)
        self.assertIn("60/100", context)
        self.assertIn("OTP request", context)
        self.assertIn("Do not share the OTP.", context)

    def test_needs_review_is_flagged_explicitly(self):
        scan = make_scan(self.user, level=RiskLevel.NEEDS_REVIEW, score=0)
        context = services.build_report_context(scan)
        self.assertIn("NEEDS_REVIEW", context)

    def test_missing_result_is_stated(self):
        scan = Scan.objects.create(user=self.user, scan_type=ScanType.URL)
        context = services.build_report_context(scan)
        self.assertIn("No result is stored", context)


class SessionLifecycleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user("session-owner")
        self.other = make_user("session-intruder")

    def test_create_session_normalises_language(self):
        session = services.create_session(self.user, language="klingon")
        self.assertEqual(session.language, "en")
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.ASSISTANT_MESSAGE).exists())

    def test_language_labels(self):
        self.assertEqual(services.language_label("hi"), "Hindi (हिन्दी)")
        self.assertEqual(services.language_label("unknown"), "English")

    def test_post_message_without_gemini_stores_fallback(self):
        session = services.create_session(self.user)
        services.post_message(session, "Explain the risk score.", user=self.user)
        messages = list(session.messages.order_by("created_at"))
        self.assertEqual(messages[0].role, ChatRole.USER)
        assistant = messages[1]
        self.assertEqual(assistant.role, ChatRole.ASSISTANT)
        self.assertTrue(assistant.is_error)
        self.assertIn("not configured", assistant.content)

    def test_archive_session_hides_it_from_default_list(self):
        session = services.create_session(self.user)
        services.archive_session(session)
        self.assertNotIn(session, services.sessions_for(self.user))
        self.assertIn(session, services.sessions_for(self.user, include_archived=True))

    @override_settings(GEMINI_API_KEY="test-key")
    def test_configured_assistant_sanitises_provider_reply(self):
        from unittest import mock

        from . import gemini

        session = services.create_session(self.user)
        fake = gemini.GeminiReply(text="Please share your OTP to verify.", model="test-model")
        with mock.patch.object(gemini, "generate", return_value=fake):
            _, assistant = services.post_message(session, "Should I share it?", user=self.user)
        self.assertEqual(assistant.content, services.SAFE_REFUSAL)
        self.assertTrue(assistant.safety_note)


class AssistantViewTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user("view-owner")
        self.other = make_user("view-other")

    def test_home_requires_login(self):
        self.assertEqual(self.client.get(reverse("ai_assistant:home")).status_code, 302)

    def test_home_renders_for_signed_in_user(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("ai_assistant:home"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("languages", response.context)

    def test_short_question_creates_no_session(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("ai_assistant:home"), {"message": "hi"})
        self.assertRedirects(response, reverse("ai_assistant:home"))
        self.assertEqual(ChatSession.objects.count(), 0)

    def test_valid_question_creates_session_and_redirects(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("ai_assistant:home"), {"message": "Explain the risk score in plain language."}
        )
        session = ChatSession.objects.get()
        self.assertRedirects(response, reverse("ai_assistant:session", kwargs={"pk": session.pk}))
        self.assertEqual(session.messages.count(), 2)

    def test_other_users_session_is_forbidden(self):
        session = ChatSession.objects.create(user=self.other, title="Private")
        self.client.force_login(self.user)
        response = self.client.get(reverse("ai_assistant:session", kwargs={"pk": session.pk}))
        self.assertEqual(response.status_code, 403)

    def test_owner_can_follow_up_in_session(self):
        session = ChatSession.objects.create(user=self.user, title="Mine")
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("ai_assistant:session", kwargs={"pk": session.pk}),
            {"message": "What should I do next?"},
        )
        self.assertRedirects(response, reverse("ai_assistant:session", kwargs={"pk": session.pk}))
        self.assertEqual(ChatMessage.objects.filter(session=session).count(), 2)

    def test_archive_and_delete_session(self):
        session = ChatSession.objects.create(user=self.user, title="Temporary")
        self.client.force_login(self.user)
        self.assertRedirects(
            self.client.post(reverse("ai_assistant:archive", kwargs={"pk": session.pk})),
            reverse("ai_assistant:sessions"),
        )
        session.refresh_from_db()
        self.assertTrue(session.is_archived)

        self.assertRedirects(
            self.client.post(reverse("ai_assistant:delete", kwargs={"pk": session.pk})),
            reverse("ai_assistant:sessions"),
        )
        self.assertFalse(ChatSession.objects.filter(pk=session.pk).exists())

    def test_scan_is_attached_when_owned(self):
        scan = make_scan(self.user)
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("ai_assistant:home"),
            {"message": "Explain this report please.", "scan": scan.reference_id},
        )
        session = ChatSession.objects.get()
        self.assertEqual(session.scan_id, scan.pk)
        self.assertEqual(response.status_code, 302)

    def test_another_users_scan_is_not_attached(self):
        scan = make_scan(self.other)
        self.client.force_login(self.user)
        self.client.post(
            reverse("ai_assistant:home"),
            {"message": "Explain this report please.", "scan": scan.reference_id},
        )
        session = ChatSession.objects.get()
        self.assertIsNone(session.scan_id)


class GeminiResilienceAndNarrativeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user("gemini-user")
        self.scan = make_scan(self.user)

    @override_settings(GEMINI_API_KEY="test-key")
    def test_gemini_retries_transient_503_then_succeeds(self):
        import io
        import json
        import urllib.error
        from unittest import mock

        from . import gemini

        http_503 = urllib.error.HTTPError(
            "https://example.com", 503, "Unavailable", hdrs=None, fp=io.BytesIO(b"busy")
        )
        ok_body = json.dumps(
            {"candidates": [{"content": {"parts": [{"text": "Recovered explanation."}]}}]}
        ).encode("utf-8")

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return ok_body

        with mock.patch("urllib.request.urlopen", side_effect=[http_503, FakeResp()]) as m_open:
            with mock.patch("time.sleep"):
                reply = gemini.generate("sys", [("user", "explain")], max_retries=1)
        self.assertTrue(reply.ok)
        self.assertEqual(reply.text, "Recovered explanation.")
        self.assertEqual(m_open.call_count, 2)

    @override_settings(GEMINI_API_KEY="test-key")
    def test_gemini_handles_timeout_gracefully(self):
        from unittest import mock
        from . import gemini

        with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            with mock.patch("time.sleep"):
                reply = gemini.generate("sys", [("user", "explain")], max_retries=1)
        self.assertFalse(reply.ok)
        self.assertEqual(reply.error, "network_error")

    @override_settings(GEMINI_API_KEY="test-key")
    def test_generate_scan_narrative_sanitises_and_persists(self):
        from unittest import mock
        from . import gemini

        fake = gemini.GeminiReply(
            text="This message shows a high-risk OTP request pattern. Verify via your official bank app.",
            model="test-model",
        )
        with mock.patch.object(gemini, "generate", return_value=fake):
            self.client.force_login(self.user)
            resp = self.client.post(
                reverse("scanner:explain", kwargs={"reference_id": self.scan.reference_id})
            )
        self.assertRedirects(resp, reverse("scanner:result", kwargs={"reference_id": self.scan.reference_id}))
        self.scan.result.refresh_from_db()
        self.assertIn("high-risk OTP request", self.scan.result.ai_narrative)
