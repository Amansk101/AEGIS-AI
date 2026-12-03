"""Tests for the audit trail and the administrator-only log explorer."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase
from django.urls import reverse

from .models import AuditAction, AuditLog, AuditSeverity
from .services import log_action

User = get_user_model()


def make_user(username: str, *, staff: bool = False):
    user = User.objects.create_user(username=username, password="AegisStr0ng!Pass")
    if staff:
        user.is_staff = True
        user.save(update_fields=["is_staff"])
    return user


class LogActionTests(TestCase):
    def setUp(self):
        self.user = make_user("auditor")

    def test_entry_records_actor_and_description(self):
        entry = log_action(
            AuditAction.SCAN_COMPLETED,
            actor=self.user,
            target_type="Scan",
            target_id="AEG-1234",
            description="Scan finished",
        )
        self.assertIsNotNone(entry)
        self.assertEqual(entry.actor, self.user)
        self.assertEqual(entry.actor_label, "auditor")
        self.assertEqual(entry.action, AuditAction.SCAN_COMPLETED)
        self.assertEqual(entry.severity, AuditSeverity.INFO)

    def test_sensitive_metadata_is_redacted(self):
        entry = log_action(
            AuditAction.CONFIG_CHANGED,
            actor=self.user,
            metadata={"password": "hunter2", "api_key": "abc", "user_otp": "123456", "note": "safe"},
        )
        self.assertEqual(entry.metadata["password"], "[redacted]")
        self.assertEqual(entry.metadata["api_key"], "[redacted]")
        self.assertEqual(entry.metadata["user_otp"], "[redacted]")
        self.assertEqual(entry.metadata["note"], "safe")

    def test_metadata_values_are_truncated_and_json_safe(self):
        entry = log_action(
            AuditAction.CONFIG_CHANGED,
            actor=self.user,
            metadata={"long": "x" * 500, "items": [1, 2, 3]},
        )
        self.assertLessEqual(len(entry.metadata["long"]), 300)
        self.assertEqual(entry.metadata["items"], ["1", "2", "3"])

    def test_actor_is_taken_from_request_when_authenticated(self):
        request = RequestFactory().post("/", REMOTE_ADDR="203.0.113.7")
        request.user = self.user
        entry = log_action(AuditAction.PROFILE_UPDATE, request=request)
        self.assertEqual(entry.actor, self.user)
        self.assertEqual(entry.ip_address, "203.0.113.7")

    def test_forwarded_ip_header_takes_precedence(self):
        request = RequestFactory().post(
            "/", REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR="198.51.100.9, 10.0.0.1"
        )
        request.user = self.user
        entry = log_action(AuditAction.LOGIN_SUCCESS, request=request)
        self.assertEqual(entry.ip_address, "198.51.100.9")

    def test_anonymous_events_are_recorded(self):
        request = RequestFactory().post("/")
        entry = log_action(AuditAction.LOGIN_FAILED, request=request, severity="WARNING")
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_label, "anonymous")
        self.assertEqual(entry.severity, AuditSeverity.WARNING)


class AuditViewTests(TestCase):
    def setUp(self):
        self.staff = make_user("audit-staff", staff=True)
        self.user = make_user("audit-user")
        self.entry = log_action(
            AuditAction.LOGIN_SUCCESS, actor=self.user, description="Signed in"
        )

    def test_anonymous_is_redirected(self):
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 302)

    def test_regular_user_cannot_read_logs(self):
        self.client.force_login(self.user)
        self.assertIn(self.client.get(reverse("audit:list")).status_code, (302, 403))

    def test_staff_can_list_logs(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:list"))
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.entry, response.context["page_obj"])

    def test_filter_by_action(self):
        log_action(AuditAction.LOGOUT, actor=self.user)
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:list"), {"action": AuditAction.LOGOUT})
        actions = [row.action for row in response.context["page_obj"]]
        self.assertEqual(actions, [AuditAction.LOGOUT])

    def test_filter_by_severity(self):
        log_action(AuditAction.SUSPICIOUS_REQUEST, actor=self.user, severity="CRITICAL")
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:list"), {"severity": "CRITICAL"})
        severities = {row.severity for row in response.context["page_obj"]}
        self.assertEqual(severities, {"CRITICAL"})

    def test_search_query(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:list"), {"q": "Signed in"})
        descriptions = [row.description for row in response.context["page_obj"]]
        self.assertIn("Signed in", descriptions)

    def test_detail_page(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:detail", kwargs={"pk": self.entry.pk}))
        self.assertEqual(response.status_code, 200)

    def test_missing_detail_is_404(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:detail", kwargs={"pk": 999999}))
        self.assertEqual(response.status_code, 404)

    def test_csv_export(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("audit:export"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response["Content-Type"])
        body = response.content.decode("utf-8")
        self.assertIn("timestamp,action,severity", body)
        self.assertIn("LOGIN_SUCCESS", body)

    def test_csv_export_requires_staff(self):
        self.client.force_login(self.user)
        self.assertIn(self.client.get(reverse("audit:export")).status_code, (302, 403))
