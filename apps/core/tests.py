"""Tests for the public site.

Covers the contact form, contact rate limiting, the branded error pages, the
landing-page statistics gate and a smoke test over every navigable page so the
whole four-area site (public / user / administrator) is verified to resolve.
"""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse

from apps.ai_assistant.models import ChatSession
from apps.audit.models import AuditAction, AuditLog
from apps.core import views as core_views
from apps.core.forms import ContactForm
from apps.core.models import ContactMessage
from apps.intelligence.models import ThreatReport
from apps.notifications.models import Notification
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan, ScanResult, ScanStatus

User = get_user_model()

VALID_MESSAGE = (
    "I received a message claiming my bank account would be blocked unless I "
    "confirmed my details. I would like to know how to report it."
)


def make_user(username: str = "owner", *, staff: bool = False, password: str = "AegisStr0ng!Pass"):
    user = User.objects.create_user(
        username=username, password=password, email=f"{username}@example.com"
    )
    if staff:
        user.is_staff = True
        user.save(update_fields=["is_staff"])
    return user


def make_scan(user, *, level: str = RiskLevel.HIGH, score: int = 55, scan_type: str = ScanType.MESSAGE):
    scan = Scan.objects.create(user=user, scan_type=scan_type, status=ScanStatus.COMPLETED)
    ScanResult.objects.create(
        scan=scan,
        risk_score=score,
        risk_level=level,
        confidence=0.7,
        summary="Test summary",
        explanation="Test explanation",
        indicators=[],
        recommendations=[],
        limitations=[],
    )
    return scan


# --------------------------------------------------------------------------- #
# contact form and view
# --------------------------------------------------------------------------- #
class ContactFormTests(TestCase):
    def test_short_message_is_rejected(self):
        form = ContactForm(
            data={
                "name": "A",
                "email": "a@example.com",
                "category": "GENERAL",
                "subject": "Hello",
                "message": "too short",
            }
        )
        self.assertFalse(form.is_valid())
        self.assertIn("message", form.errors)

    def test_valid_message_is_accepted(self):
        form = ContactForm(
            data={
                "name": "A",
                "email": "a@example.com",
                "category": "SECURITY",
                "subject": "Suspicious message",
                "message": VALID_MESSAGE,
            }
        )
        self.assertTrue(form.is_valid())


class ContactViewTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_get_renders(self):
        response = self.client.get(reverse("core:contact"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "AEGIS AI")

    def test_post_creates_message_and_audit_entry(self):
        response = self.client.post(
            reverse("core:contact"),
            {
                "name": "A",
                "email": "a@example.com",
                "category": "SECURITY",
                "subject": "Suspicious message",
                "message": VALID_MESSAGE,
            },
        )
        self.assertRedirects(response, reverse("core:contact"))
        self.assertEqual(ContactMessage.objects.count(), 1)
        self.assertEqual(ContactMessage.objects.get().ip_address, "127.0.0.1")
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.CONTACT_MESSAGE).exists()
        )


@override_settings(RATE_LIMITS={"contact_form": "1/1h"})
class ContactRateLimitTests(TestCase):
    def test_second_submission_is_throttled(self):
        cache.clear()
        payload = {
            "name": "A",
            "email": "a@example.com",
            "category": "GENERAL",
            "subject": "Hello",
            "message": VALID_MESSAGE,
        }
        first = self.client.post(reverse("core:contact"), payload)
        self.assertEqual(first.status_code, 302)

        second = self.client.post(reverse("core:contact"), payload)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(ContactMessage.objects.count(), 1)


# --------------------------------------------------------------------------- #
# error pages and landing statistics
# --------------------------------------------------------------------------- #
class ErrorPageTests(TestCase):
    def test_error_views_return_their_status_codes(self):
        request = RequestFactory().get("/")
        self.assertEqual(core_views.custom_400(request).status_code, 400)
        self.assertEqual(core_views.custom_403(request).status_code, 403)
        self.assertEqual(core_views.custom_404(request).status_code, 404)
        self.assertEqual(core_views.custom_429(request).status_code, 429)
        self.assertEqual(core_views.custom_500(request).status_code, 500)


class LandingStatisticsTests(TestCase):
    def test_landing_renders(self):
        self.assertEqual(self.client.get(reverse("core:landing")).status_code, 200)

    def test_statistics_hidden_below_threshold(self):
        user = make_user()
        Scan.objects.create(user=user, scan_type=ScanType.MESSAGE, status=ScanStatus.COMPLETED)
        response = self.client.get(reverse("core:landing"))
        self.assertIsNone(response.context["stats"])

    def test_statistics_shown_at_threshold(self):
        user = make_user()
        Scan.objects.bulk_create(
            [
                Scan(
                    reference_id=f"AEG-THRESH{index:04d}",
                    user=user,
                    scan_type=ScanType.MESSAGE,
                    status=ScanStatus.COMPLETED,
                )
                for index in range(25)
            ]
        )
        response = self.client.get(reverse("core:landing"))
        self.assertIsNotNone(response.context["stats"])
        self.assertEqual(response.context["stats"]["total_scans"], 25)


# --------------------------------------------------------------------------- #
# whole-site smoke test
# --------------------------------------------------------------------------- #
class UrlSmokeTests(TestCase):
    """Every listed page must exist and render without a server error."""

    def setUp(self):
        self.owner = make_user("smokeowner")
        self.staff = make_user("smokestaff", staff=True)
        self.scan = make_scan(self.owner)
        self.session = ChatSession.objects.create(user=self.owner, title="Smoke session")
        Notification.objects.create(user=self.owner, title="Smoke notification")
        self.report = ThreatReport.objects.create(
            reporter=self.owner,
            indicator_type="PHISHING_DOMAIN",
            value="smoke-evil.com",
        )
        self.audit_entry = AuditLog.objects.create(
            action=AuditAction.LOGIN_SUCCESS, description="smoke"
        )

    def _check(self, url: str, client: Client, allowed=(200,)):
        response = client.get(url)
        self.assertNotEqual(
            response.status_code, 500, msg=f"{url} returned HTTP 500"
        )
        self.assertIn(
            response.status_code, tuple(allowed), msg=f"{url} returned HTTP {response.status_code}"
        )

    def test_public_pages_are_reachable(self):
        client = Client()
        for name in [
            "core:landing",
            "core:about",
            "core:features",
            "core:how_it_works",
            "core:security",
            "core:responsible_ai",
            "core:faq",
            "core:contact",
            "core:privacy",
            "core:terms",
            "accounts:register",
            "accounts:login",
            "accounts:password_reset",
            "accounts:password_reset_done",
            "accounts:password_reset_complete",
        ]:
            self._check(reverse(name), client, allowed=(200,))
        self._check(
            reverse(
                "accounts:password_reset_confirm",
                kwargs={"uidb64": "AA", "token": "set-password"},
            ),
            client,
            allowed=(200, 302),
        )

    def test_protected_pages_redirect_anonymous_users(self):
        client = Client()
        for name in [
            "dashboard:home",
            "scanner:centre",
            "reports:index",
            "notifications:list",
            "intelligence:my_reports",
            "ai_assistant:home",
            "accounts:profile",
            "accounts:security",
        ]:
            self._check(reverse(name), client, allowed=(302,))

    def test_owner_pages_render(self):
        client = Client()
        client.force_login(self.owner)
        reference = self.scan.reference_id
        for url in [
            reverse("dashboard:home"),
            reverse("scanner:centre"),
            reverse("scanner:history"),
            reverse("scanner:message"),
            reverse("scanner:url"),
            reverse("scanner:screenshot"),
            reverse("scanner:upi"),
            reverse("scanner:qr"),
            reverse("scanner:voice"),
            reverse("scanner:result", kwargs={"reference_id": reference}),
            reverse("scanner:status", kwargs={"reference_id": reference}),
            reverse("reports:index"),
            reverse("reports:view", kwargs={"reference_id": reference}),
            reverse("reports:print", kwargs={"reference_id": reference}),
            reverse("reports:csv", kwargs={"reference_id": reference}),
            reverse("reports:json", kwargs={"reference_id": reference}),
            reverse("cases:list"),
            reverse("cases:create"),
            reverse("notifications:list"),
            reverse("intelligence:my_reports"),
            reverse("intelligence:submit_report"),
            reverse("intelligence:graph"),
            reverse("intelligence:graph_data"),
            reverse("ai_assistant:home"),
            reverse("ai_assistant:sessions"),
            reverse("ai_assistant:session", kwargs={"pk": self.session.pk}),
            reverse("accounts:profile"),
            reverse("accounts:security"),
            reverse("accounts:password_change"),
            reverse("accounts:delete_account"),
        ]:
            self._check(url, client, allowed=(200,))

        # PDF export either succeeds or falls back to the print view.
        self._check(
            reverse("reports:pdf", kwargs={"reference_id": reference}),
            client,
            allowed=(200, 302),
        )

    def test_owner_cannot_reach_administrator_pages(self):
        client = Client()
        client.force_login(self.owner)
        for url in [
            reverse("dashboard:staff_home"),
            reverse("dashboard:staff_analytics"),
            reverse("dashboard:staff_users"),
            reverse("dashboard:staff_config"),
            reverse("audit:list"),
            reverse("intelligence:indicator_list"),
            reverse("intelligence:report_queue"),
            reverse("intelligence:dataset_list"),
            reverse("intelligence:evaluation"),
        ]:
            self._check(url, client, allowed=(302, 403))

    def test_administrator_pages_render(self):
        client = Client()
        client.force_login(self.staff)
        for url in [
            reverse("dashboard:staff_home"),
            reverse("dashboard:staff_analytics"),
            reverse("dashboard:staff_users"),
            reverse("dashboard:staff_config"),
            reverse("audit:list"),
            reverse("audit:detail", kwargs={"pk": self.audit_entry.pk}),
            reverse("intelligence:indicator_list"),
            reverse("intelligence:indicator_create"),
            reverse("intelligence:report_queue"),
            reverse("intelligence:report_detail", kwargs={"pk": self.report.pk}),
            reverse("intelligence:dataset_list"),
            reverse("intelligence:evaluation"),
        ]:
            self._check(url, client, allowed=(200,))

        export = client.get(reverse("audit:export"))
        self.assertEqual(export.status_code, 200)
        self.assertIn("text/csv", export["Content-Type"])
