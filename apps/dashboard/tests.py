"""Tests for the user dashboard and the administrator console."""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.audit.models import AuditAction, AuditLog
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan, ScanResult, ScanStatus

from .views import _levels_payload, _trend_payload, _type_payload

User = get_user_model()

STAFF_PAGES = [
    "dashboard:staff_home",
    "dashboard:staff_analytics",
    "dashboard:staff_users",
    "dashboard:staff_config",
]


def make_user(username: str, *, staff: bool = False):
    user = User.objects.create_user(username=username, password="AegisStr0ng!Pass")
    if staff:
        user.is_staff = True
        user.save(update_fields=["is_staff"])
    return user


class ChartPayloadTests(TestCase):
    def test_levels_payload_orders_critical_first(self):
        payload = _levels_payload({RiskLevel.CRITICAL: 2, RiskLevel.LOW: 5})
        self.assertEqual(payload["labels"][0], "Critical")
        self.assertEqual(payload["values"][0], 2)
        self.assertEqual(len(payload["colors"]), len(payload["labels"]))

    def test_trend_payload_has_fourteen_buckets(self):
        payload = _trend_payload(Scan.objects.all())
        self.assertEqual(len(payload["labels"]), 14)
        self.assertEqual(len(payload["values"]), 14)

    def test_type_payload_covers_every_scan_type(self):
        payload = _type_payload(Scan.objects.all())
        self.assertEqual(len(payload["labels"]), len(ScanType.choices))


class UserDashboardTests(TestCase):
    def setUp(self):
        self.user = make_user("dashuser")

    def test_login_required(self):
        self.assertEqual(self.client.get(reverse("dashboard:home")).status_code, 302)

    def test_renders_with_counts(self):
        scan = Scan.objects.create(
            user=self.user, scan_type=ScanType.MESSAGE, status=ScanStatus.COMPLETED
        )
        ScanResult.objects.create(
            scan=scan, risk_score=80, risk_level=RiskLevel.CRITICAL, confidence=0.9
        )
        self.client.force_login(self.user)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["total_scans"], 1)
        self.assertEqual(response.context["high_risk_count"], 1)
        self.assertTrue(response.context["has_data"])

    def test_only_own_scans_are_counted(self):
        other = make_user("otheruser")
        Scan.objects.create(user=other, scan_type=ScanType.URL, status=ScanStatus.COMPLETED)
        self.client.force_login(self.user)
        response = self.client.get(reverse("dashboard:home"))
        self.assertEqual(response.context["total_scans"], 0)
        self.assertFalse(response.context["has_data"])


class StaffAccessTests(TestCase):
    def setUp(self):
        self.user = make_user("plainuser")
        self.staff = make_user("staffuser", staff=True)

    def test_anonymous_is_redirected(self):
        for name in STAFF_PAGES:
            self.assertEqual(self.client.get(reverse(name)).status_code, 302)

    def test_regular_user_is_redirected(self):
        self.client.force_login(self.user)
        for name in STAFF_PAGES:
            self.assertIn(self.client.get(reverse(name)).status_code, (302, 403))

    def test_staff_can_open_every_console_page(self):
        self.client.force_login(self.staff)
        for name in STAFF_PAGES:
            self.assertEqual(
                self.client.get(reverse(name)).status_code, 200, msg=name
            )

    def test_configuration_page_never_leaks_secrets(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("dashboard:staff_config"))
        self.assertEqual(response.status_code, 200)
        if settings.SECRET_KEY:
            self.assertNotContains(response, settings.SECRET_KEY)


class StaffUserActionTests(TestCase):
    def setUp(self):
        self.staff = make_user("moderator", staff=True)
        self.target = make_user("targetuser")
        self.client.force_login(self.staff)

    def test_suspend_deactivates_account_and_audits(self):
        response = self.client.post(
            reverse("dashboard:staff_user_action", kwargs={"user_id": self.target.pk}),
            {"action": "suspend", "reason": "Repeated abuse"},
        )
        self.assertRedirects(response, reverse("dashboard:staff_users"))
        self.target.refresh_from_db()
        self.assertFalse(self.target.is_active)
        profile = self.target.profile
        self.assertTrue(profile.is_suspended)
        self.assertEqual(profile.suspended_reason, "Repeated abuse")
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.USER_SUSPENDED).exists())

    def test_reactivate_restores_account(self):
        profile = self.target.profile
        profile.suspend("temporary")
        self.target.is_active = False
        self.target.save(update_fields=["is_active"])

        response = self.client.post(
            reverse("dashboard:staff_user_action", kwargs={"user_id": self.target.pk}),
            {"action": "reactivate"},
        )
        self.assertRedirects(response, reverse("dashboard:staff_users"))
        self.target.refresh_from_db()
        self.assertTrue(self.target.is_active)
        self.assertFalse(self.target.profile.is_suspended)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.USER_REACTIVATED).exists())

    def test_administrator_cannot_moderate_themselves(self):
        response = self.client.post(
            reverse("dashboard:staff_user_action", kwargs={"user_id": self.staff.pk}),
            {"action": "suspend"},
        )
        self.assertRedirects(response, reverse("dashboard:staff_users"))
        self.staff.refresh_from_db()
        self.assertTrue(self.staff.is_active)
        self.assertFalse(self.staff.profile.is_suspended)

    def test_unknown_action_is_rejected(self):
        response = self.client.post(
            reverse("dashboard:staff_user_action", kwargs={"user_id": self.target.pk}),
            {"action": "explode"},
        )
        self.assertRedirects(response, reverse("dashboard:staff_users"))
        self.target.refresh_from_db()
        self.assertTrue(self.target.is_active)

    def test_get_requests_are_ignored(self):
        response = self.client.get(
            reverse("dashboard:staff_user_action", kwargs={"user_id": self.target.pk})
        )
        self.assertRedirects(response, reverse("dashboard:staff_users"))


class StaffUserSearchTests(TestCase):
    def setUp(self):
        self.staff = make_user("searcher", staff=True)
        make_user("findme")
        make_user("hidden")
        self.client.force_login(self.staff)

    def test_query_filters_users(self):
        response = self.client.get(reverse("dashboard:staff_users"), {"q": "findme"})
        usernames = [u.username for u in response.context["page_obj"]]
        self.assertIn("findme", usernames)
        self.assertNotIn("hidden", usernames)

    def test_status_filter_staff_only(self):
        response = self.client.get(reverse("dashboard:staff_users"), {"status": "staff"})
        usernames = [u.username for u in response.context["page_obj"]]
        self.assertIn("searcher", usernames)
        self.assertNotIn("hidden", usernames)

    def test_user_dashboard_exposes_all_six_risk_counts_and_category_chart(self):
        plain = make_user("sixcards")
        scan = Scan.objects.create(user=plain, scan_type=ScanType.MESSAGE, status=ScanStatus.COMPLETED)
        ScanResult.objects.create(scan=scan, risk_score=25, risk_level=RiskLevel.MEDIUM, confidence=0.6)
        self.client.force_login(plain)
        resp = self.client.get(reverse("dashboard:home"))
        self.assertEqual(resp.status_code, 200)
        for key in ("total_scans", "low_count", "medium_count", "high_only_count", "critical_count", "review_count", "category_chart"):
            self.assertIn(key, resp.context)
        self.assertEqual(resp.context["medium_count"], 1)
