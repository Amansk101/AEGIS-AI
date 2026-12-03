"""Tests for Cyber Case Management."""

from __future__ import annotations

import json

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.audit.models import AuditAction, AuditLog
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.scanner.models import Scan, ScanResult, ScanStatus

from .models import InvestigationCase


def _make_user(name: str, *, staff: bool = False):
    User = get_user_model()
    return User.objects.create_user(
        username=name,
        email=f"{name}@example.test",
        password="Aegis-Test-Password-123!",
        is_staff=staff,
    )


def _make_scan(user):
    scan = Scan.objects.create(
        user=user,
        scan_type=ScanType.MESSAGE,
        status=ScanStatus.COMPLETED,
        input_preview="Share OTP to avoid KYC freeze",
    )
    ScanResult.objects.create(
        scan=scan,
        risk_score=74,
        risk_level=RiskLevel.CRITICAL,
        confidence=0.82,
    )
    return scan


class CaseManagementTests(TestCase):
    def setUp(self):
        self.owner = _make_user("case-owner")
        self.other = _make_user("case-other")
        self.staff = _make_user("case-staff", staff=True)
        self.scan = _make_scan(self.owner)

    def test_case_lifecycle_and_from_scan(self):
        self.client.force_login(self.owner)
        resp = self.client.post(
            reverse("cases:from_scan", kwargs={"reference_id": self.scan.reference_id}),
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        case = InvestigationCase.objects.get(owner=self.owner)
        self.assertTrue(case.reference_id.startswith("CASE-"))
        self.assertEqual(case.priority, InvestigationCase.Priority.CRITICAL)
        self.assertIn(self.scan, case.scans.all())
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.CASE_CREATED).exists())

        # Add note
        self.client.post(
            reverse("cases:add_note", kwargs={"reference_id": case.reference_id}),
            {"content": "Reported to bank nodal desk and cybercrime 1930."},
        )
        self.assertEqual(case.notes.count(), 1)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.CASE_NOTE_ADDED).exists())

        # Update status
        self.client.post(
            reverse("cases:update", kwargs={"reference_id": case.reference_id}),
            {
                "title": "Updated KYC Scam Case",
                "status": InvestigationCase.Status.RESOLVED,
                "priority": InvestigationCase.Priority.HIGH,
                "description": "Resolved after bank freeze confirmation.",
                "scans": [self.scan.pk],
            },
        )
        case.refresh_from_db()
        self.assertEqual(case.status, InvestigationCase.Status.RESOLVED)
        self.assertEqual(case.title, "Updated KYC Scam Case")

        # Export JSON & Print
        json_resp = self.client.get(reverse("cases:export_json", kwargs={"reference_id": case.reference_id}))
        self.assertEqual(json_resp.status_code, 200)
        payload = json.loads(json_resp.content.decode("utf-8"))
        self.assertEqual(payload["case"]["reference_id"], case.reference_id)
        self.assertEqual(len(payload["notes"]), 1)

        print_resp = self.client.get(reverse("cases:print", kwargs={"reference_id": case.reference_id}))
        self.assertEqual(print_resp.status_code, 200)

    def test_case_authorization_isolation(self):
        case = InvestigationCase.objects.create(
            owner=self.owner,
            title="Private Fraud Investigation",
        )
        self.client.force_login(self.other)
        self.assertEqual(
            self.client.get(reverse("cases:detail", kwargs={"reference_id": case.reference_id})).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse("cases:from_scan", kwargs={"reference_id": self.scan.reference_id})
            ).status_code,
            403,
        )

        # Staff can inspect
        self.client.force_login(self.staff)
        self.assertEqual(
            self.client.get(reverse("cases:detail", kwargs={"reference_id": case.reference_id})).status_code,
            200,
        )
