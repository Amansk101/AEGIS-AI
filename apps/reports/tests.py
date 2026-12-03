"""Tests for report rendering: HTML, print view and PDF fallback."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.audit.models import AuditAction, AuditLog
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan, ScanResult, ScanStatus

from . import services

User = get_user_model()


def make_user(username: str):
    return User.objects.create_user(username=username, password="AegisStr0ng!Pass")


def make_scan(user, *, level: str = RiskLevel.HIGH, score: int = 58, with_result: bool = True):
    scan = Scan.objects.create(
        user=user,
        scan_type=ScanType.MESSAGE,
        status=ScanStatus.COMPLETED if with_result else ScanStatus.PENDING,
        input_preview="Dear customer …",
    )
    if with_result:
        ScanResult.objects.create(
            scan=scan,
            risk_score=score,
            risk_level=level,
            confidence=0.66,
            summary="Fraud indicators found",
            explanation="The message asks the reader to share an OTP.",
            indicators=[],
            recommendations=["Do not act on the message."],
            limitations=["Only the supplied text was analysed."],
        )
    return scan


class ReportContextTests(TestCase):
    def test_context_carries_disclaimer_and_guidance(self):
        scan = make_scan(make_user("ctx"))
        context = services.build_report_context(scan)
        self.assertIn("likelihood assessment", context["disclaimer"])
        self.assertTrue(context["guidance"])
        self.assertEqual(context["risk_score"], 58)
        self.assertEqual(context["confidence_percent"], 66)

    def test_missing_result_defaults_to_needs_review(self):
        scan = make_scan(make_user("ctx2"), with_result=False)
        context = services.build_report_context(scan)
        self.assertEqual(context["risk_level"], RiskLevel.NEEDS_REVIEW)
        self.assertEqual(context["risk_score"], 0)


class ReportViewTests(TestCase):
    def setUp(self):
        self.owner = make_user("report-owner")
        self.other = make_user("report-other")
        self.staff = make_user("report-staff")
        self.staff.is_staff = True
        self.staff.save(update_fields=["is_staff"])
        self.scan = make_scan(self.owner)

    def test_index_requires_login(self):
        self.assertEqual(self.client.get(reverse("reports:index")).status_code, 302)

    def test_index_lists_only_own_completed_reports(self):
        make_scan(self.other)
        make_scan(self.owner, with_result=False)  # PENDING is excluded
        self.client.force_login(self.owner)
        response = self.client.get(reverse("reports:index"))
        references = [s.reference_id for s in response.context["page_obj"]]
        self.assertEqual(references, [self.scan.reference_id])

    def test_report_view_is_object_scoped(self):
        self.client.force_login(self.other)
        response = self.client.get(
            reverse("reports:view", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(response.status_code, 403)

    def test_owner_can_view_report_and_it_is_audited(self):
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:view", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.scan.reference_id)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.REPORT_VIEWED).exists())

    def test_staff_can_view_any_report(self):
        self.client.force_login(self.staff)
        response = self.client.get(
            reverse("reports:view", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)

    def test_report_without_result_redirects_to_history(self):
        pending = make_scan(self.owner, with_result=False)
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:view", kwargs={"reference_id": pending.reference_id})
        )
        self.assertRedirects(response, reverse("scanner:history"))

    def test_print_view_renders(self):
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:print", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["print_mode"])

    def test_print_view_without_result_is_404(self):
        pending = make_scan(self.owner, with_result=False)
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:print", kwargs={"reference_id": pending.reference_id})
        )
        self.assertEqual(response.status_code, 404)

    def test_pdf_export_succeeds_or_falls_back(self):
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:pdf", kwargs={"reference_id": self.scan.reference_id})
        )
        if response.status_code == 200:
            self.assertEqual(response["Content-Type"], "application/pdf")
            self.assertIn(self.scan.reference_id, response["Content-Disposition"])
        else:
            # ReportLab is unavailable: the view redirects to the print page.
            self.assertEqual(response.status_code, 302)
            self.assertIn(reverse("reports:print", kwargs={"reference_id": self.scan.reference_id}),
                          response["Location"])

    def test_reportlab_pdf_renders_bytes(self):
        self.client.force_login(self.owner)
        response = self.client.get(
            reverse("reports:pdf", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF"))

    def test_csv_and_json_exports_and_formula_safety(self):
        from apps.scanner.models import Evidence
        from apps.risk_engine.constants import EvidenceSource, IndicatorCategory

        Evidence.objects.create(
            result=self.scan.result,
            key="formula-test-1",
            category=IndicatorCategory.URGENCY_PRESSURE,
            label='=HYPERLINK("http://evil.example")',
            description="+SUM(A1:A2)",
            snippet="urgent payload",
            severity="MEDIUM",
            weight=10,
            source=EvidenceSource.RULE,
        )
        Evidence.objects.create(
            result=self.scan.result,
            key="formula-test-2",
            category=IndicatorCategory.OTP_REQUEST,
            label="Formula snippet check",
            description="",
            snippet="@CMD|' /C calc'!A0",
            severity="HIGH",
            weight=15,
            source=EvidenceSource.RULE,
        )
        self.assertEqual(services.csv_safe_cell("@CMD"), "'@CMD")
        self.client.force_login(self.owner)
        csv_resp = self.client.get(
            reverse("reports:csv", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(csv_resp.status_code, 200)
        self.assertEqual(csv_resp["Content-Type"], "text/csv; charset=utf-8")
        text = csv_resp.content.decode("utf-8")
        self.assertIn("'=HYPERLINK", text)
        self.assertIn("'+SUM(A1:A2)", text)
        self.assertIn("'@CMD", text)

        json_resp = self.client.get(
            reverse("reports:json", kwargs={"reference_id": self.scan.reference_id})
        )
        self.assertEqual(json_resp.status_code, 200)
        self.assertEqual(json_resp["Content-Type"], "application/json; charset=utf-8")
        import json as _json
        payload = _json.loads(json_resp.content.decode("utf-8"))
        self.assertEqual(payload["scan"]["reference_id"], self.scan.reference_id)
        self.assertEqual(payload["assessment"]["risk_score"], 58)

    def test_csv_and_json_are_owner_scoped(self):
        self.client.force_login(self.other)
        self.assertEqual(
            self.client.get(reverse("reports:csv", kwargs={"reference_id": self.scan.reference_id})).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(reverse("reports:json", kwargs={"reference_id": self.scan.reference_id})).status_code,
            403,
        )

    def test_index_search_and_filters(self):
        self.client.force_login(self.owner)
        resp = self.client.get(reverse("reports:index"), {"q": self.scan.reference_id, "risk": "HIGH"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual([s.reference_id for s in resp.context["page_obj"]], [self.scan.reference_id])

        empty = self.client.get(reverse("reports:index"), {"risk": "LOW"})
        self.assertEqual(list(empty.context["page_obj"]), [])
