"""Tests for threat intelligence.

The critical guarantees verified here are:

* a user submission is **never** auto-promoted to a verified threat;
* only a verified, unexpired indicator influences a scan's score;
* administrator verification is always written to the audit trail.
"""

from __future__ import annotations

import datetime as dt

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditAction, AuditLog
from apps.risk_engine.constants import IndicatorCategory

from . import services
from .models import ThreatIndicator, ThreatReport, hash_indicator

User = get_user_model()


def make_user(username: str, *, staff: bool = False):
    user = User.objects.create_user(username=username, password="AegisStr0ng!Pass")
    if staff:
        user.is_staff = True
        user.save(update_fields=["is_staff"])
    return user


def make_indicator(*, value="evil-example.com", status=ThreatIndicator.VerificationStatus.VERIFIED,
                   indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN, expires_at=None):
    return ThreatIndicator.objects.create(
        indicator_type=indicator_type,
        value=value,
        verification_status=status,
        confidence=0.8,
        expires_at=expires_at,
    )


class FindVerifiedTests(TestCase):
    def test_unverified_indicator_is_not_returned(self):
        make_indicator(status=ThreatIndicator.VerificationStatus.UNVERIFIED)
        self.assertIsNone(
            services.find_verified(ThreatIndicator.IndicatorType.PHISHING_DOMAIN, "evil-example.com")
        )

    def test_pending_indicator_is_not_returned(self):
        make_indicator(status=ThreatIndicator.VerificationStatus.PENDING_REVIEW)
        self.assertIsNone(
            services.find_verified(ThreatIndicator.IndicatorType.PHISHING_DOMAIN, "evil-example.com")
        )

    def test_verified_indicator_is_returned(self):
        indicator = make_indicator()
        found = services.find_verified(
            ThreatIndicator.IndicatorType.PHISHING_DOMAIN, "evil-example.com"
        )
        self.assertEqual(found, indicator)

    def test_verified_but_expired_indicator_is_not_returned(self):
        make_indicator(expires_at=timezone.now() - dt.timedelta(days=1))
        self.assertIsNone(
            services.find_verified(ThreatIndicator.IndicatorType.PHISHING_DOMAIN, "evil-example.com")
        )

    def test_empty_value_returns_none(self):
        self.assertIsNone(services.find_verified(ThreatIndicator.IndicatorType.PHISHING_DOMAIN, ""))


class MatchesForTests(TestCase):
    def test_verified_domain_matches_a_url_by_registrable_domain(self):
        indicator = make_indicator(value="evil-example.com")
        matches = services.matches_for(urls=["https://login.evil-example.com/verify"])
        self.assertIn(indicator, matches)

    def test_unverified_domain_does_not_match(self):
        make_indicator(
            value="evil-example.com", status=ThreatIndicator.VerificationStatus.PENDING_REVIEW
        )
        self.assertEqual(services.matches_for(urls=["https://evil-example.com"]), [])

    def test_verified_upi_id_matches(self):
        indicator = make_indicator(
            indicator_type=ThreatIndicator.IndicatorType.SUSPICIOUS_UPI, value="scam@okaxis"
        )
        matches = services.matches_for(upi_ids=["scam@okaxis"])
        self.assertIn(indicator, matches)

    def test_evidence_uses_critical_weight_and_external_source(self):
        make_indicator(value="evil-example.com", indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN)
        evidence = services.build_known_indicator_evidence({"urls_found": ["https://evil-example.com/login"]})
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].category, IndicatorCategory.EXTERNAL_REPUTATION_HIT)
        self.assertEqual(evidence[0].severity, "CRITICAL")
        self.assertGreaterEqual(evidence[0].weight, 30)


class CreateIndicatorTests(TestCase):
    def test_create_indicator_is_verified_and_audited(self):
        admin = make_user("admin-ind", staff=True)
        indicator = services.create_indicator(
            admin=admin,
            indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
            value="fresh-bad.com",
            title="Fresh bad domain",
        )
        self.assertEqual(indicator.verification_status, ThreatIndicator.VerificationStatus.VERIFIED)
        self.assertTrue(indicator.is_active)
        self.assertEqual(indicator.verified_by, admin)
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.THREAT_INDICATOR_CREATED).exists()
        )


class SetVerificationTests(TestCase):
    def setUp(self):
        self.admin = make_user("admin-verify", staff=True)
        self.indicator = make_indicator(
            value="candidate.com", status=ThreatIndicator.VerificationStatus.PENDING_REVIEW
        )

    def test_verify_marks_indicator_active(self):
        services.set_verification(self.indicator, admin=self.admin, verified=True)
        self.indicator.refresh_from_db()
        self.assertTrue(self.indicator.is_active)
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.THREAT_INDICATOR_VERIFIED).exists()
        )

    def test_reject_leaves_indicator_inactive(self):
        services.set_verification(self.indicator, admin=self.admin, verified=False, note="Not confirmed")
        self.indicator.refresh_from_db()
        self.assertEqual(
            self.indicator.verification_status, ThreatIndicator.VerificationStatus.REJECTED
        )
        self.assertFalse(self.indicator.is_active)
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.THREAT_INDICATOR_REJECTED).exists()
        )


class ReportReviewTests(TestCase):
    def setUp(self):
        self.admin = make_user("admin-review", staff=True)
        self.reporter = make_user("reporter")
        self.report = ThreatReport.objects.create(
            reporter=self.reporter,
            indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
            value="user-reported.com",
            status=ThreatReport.Status.PENDING,
        )

    def test_submission_alone_creates_no_indicator(self):
        self.assertEqual(ThreatIndicator.objects.count(), 0)

    def test_approval_promotes_report_to_verified_indicator(self):
        services.review_report(self.report, admin=self.admin, approve=True, note="Confirmed")
        self.report.refresh_from_db()
        self.assertEqual(self.report.status, ThreatReport.Status.VERIFIED)
        self.assertIsNotNone(self.report.promoted_indicator)
        self.assertTrue(self.report.promoted_indicator.is_active)
        self.assertEqual(self.report.promoted_indicator.source, ThreatIndicator.Source.USER_REPORT)

    def test_rejection_creates_no_indicator(self):
        services.review_report(self.report, admin=self.admin, approve=False, note="Cannot confirm")
        self.report.refresh_from_db()
        self.assertEqual(self.report.status, ThreatReport.Status.REJECTED)
        self.assertEqual(ThreatIndicator.objects.count(), 0)
        self.assertIsNone(self.report.promoted_indicator)

    def test_overlapping_reports_exclude_self(self):
        other = ThreatReport.objects.create(
            reporter=self.reporter,
            indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
            value="USER-REPORTED.COM",
        )
        overlaps = list(services.overlapping_reports(self.report))
        self.assertIn(other, overlaps)
        self.assertNotIn(self.report, overlaps)


class IntelligenceViewTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user("reporter-view")
        self.staff = make_user("admin-view", staff=True)

    def test_my_reports_requires_login(self):
        self.assertEqual(self.client.get(reverse("intelligence:my_reports")).status_code, 302)

    def test_submit_report_creates_pending_report_and_audit(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("intelligence:submit_report"),
            {
                "indicator_type": ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
                "value": "submit-me.com",
                "description": "Received a fake bank SMS pointing here.",
            },
        )
        self.assertRedirects(response, reverse("intelligence:my_reports"))
        report = ThreatReport.objects.get()
        self.assertEqual(report.status, ThreatReport.Status.PENDING)
        self.assertEqual(report.reporter, self.user)
        self.assertEqual(ThreatIndicator.objects.count(), 0)
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.THREAT_REPORT_SUBMITTED).exists()
        )

    def test_indicator_list_is_staff_only(self):
        self.client.force_login(self.user)
        self.assertIn(
            self.client.get(reverse("intelligence:indicator_list")).status_code, (302, 403)
        )
        self.client.force_login(self.staff)
        self.assertEqual(
            self.client.get(reverse("intelligence:indicator_list")).status_code, 200
        )

    def test_indicator_create_requires_staff(self):
        self.client.force_login(self.user)
        self.assertIn(
            self.client.get(reverse("intelligence:indicator_create")).status_code, (302, 403)
        )
        self.client.force_login(self.staff)
        response = self.client.post(
            reverse("intelligence:indicator_create"),
            {
                "indicator_type": ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
                "value": "posted-bad.com",
                "title": "Posted bad domain",
                "confidence": "0.9",
            },
        )
        self.assertRedirects(response, reverse("intelligence:indicator_list"))
        self.assertTrue(
            ThreatIndicator.objects.filter(value_hash=hash_indicator(
                ThreatIndicator.IndicatorType.PHISHING_DOMAIN, "posted-bad.com"
            )).exists()
        )

    def test_report_queue_and_review_flow(self):
        report = ThreatReport.objects.create(
            reporter=self.user,
            indicator_type=ThreatIndicator.IndicatorType.SCAM_PHONE,
            value="+91 90000 00000",
        )
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("intelligence:report_queue")).status_code, 200)
        self.assertEqual(
            self.client.get(
                reverse("intelligence:report_detail", kwargs={"pk": report.pk})
            ).status_code,
            200,
        )
        response = self.client.post(
            reverse("intelligence:report_review", kwargs={"pk": report.pk}),
            {"decision": "approve", "note": "Confirmed by telemetry"},
        )
        self.assertRedirects(response, reverse("intelligence:report_queue"))
        report.refresh_from_db()
        self.assertEqual(report.status, ThreatReport.Status.VERIFIED)
        self.assertIsNotNone(report.promoted_indicator)

    def test_indicator_set_status_requires_staff(self):
        indicator = make_indicator(value="status-check.com")
        url = reverse("intelligence:indicator_set_status", kwargs={"pk": indicator.pk})

        self.client.force_login(self.user)
        self.assertIn(self.client.post(url, {"decision": "reject"}).status_code, (302, 403))

        self.client.force_login(self.staff)
        response = self.client.post(url, {"decision": "reject", "note": "Cleared"})
        self.assertRedirects(response, reverse("intelligence:indicator_list"))
        indicator.refresh_from_db()
        self.assertEqual(
            indicator.verification_status, ThreatIndicator.VerificationStatus.REJECTED
        )

    def test_indicator_expire_and_edit_staff_only(self):
        indicator = make_indicator(value="expire-me.com")
        url = reverse("intelligence:indicator_set_status", kwargs={"pk": indicator.pk})
        self.client.force_login(self.staff)
        self.client.post(url, {"decision": "expire", "note": "Old campaign"})
        indicator.refresh_from_db()
        self.assertEqual(indicator.verification_status, ThreatIndicator.VerificationStatus.EXPIRED)
        self.assertFalse(indicator.is_active)

        edit_url = reverse("intelligence:indicator_edit", kwargs={"pk": indicator.pk})
        self.assertEqual(self.client.get(edit_url).status_code, 200)
        self.client.post(
            edit_url,
            {
                "indicator_type": indicator.indicator_type,
                "value": "expire-me.com",
                "title": "Updated title",
                "confidence": "0.75",
            },
        )
        indicator.refresh_from_db()
        self.assertEqual(indicator.title, "Updated title")


class DatasetAndEvaluationTests(TestCase):
    def setUp(self):
        self.user = make_user("ds-user")
        self.staff = make_user("ds-staff", staff=True)

    def test_seed_evaluate_and_export_jsonl(self):
        from .models import DatasetSample, EvaluationRun

        added = services.seed_starter_dataset(admin=self.staff)
        self.assertGreaterEqual(added, 10)
        self.assertEqual(services.seed_starter_dataset(admin=self.staff), 0)  # idempotent

        run = services.run_detector_evaluation(executed_by=self.staff)
        self.assertIsInstance(run, EvaluationRun)
        self.assertEqual(run.total_samples, DatasetSample.objects.filter(
            verification_status=DatasetSample.VerificationStatus.VERIFIED
        ).count())
        self.assertGreaterEqual(run.f1_score, 0.8)

        # Unverified user reports must never appear in fine-tuning JSONL export
        DatasetSample.objects.create(
            input_type="MESSAGE",
            safe_text="unverified-sample-should-not-export",
            label=DatasetSample.Label.SCAM,
            verification_status=DatasetSample.VerificationStatus.PENDING,
        )
        jsonl = services.export_finetuning_jsonl()
        self.assertNotIn("unverified-sample-should-not-export", jsonl)

    def test_dataset_and_evaluation_views_are_staff_only(self):
        self.client.force_login(self.user)
        self.assertIn(self.client.get(reverse("intelligence:dataset_list")).status_code, (302, 403))
        self.assertIn(self.client.get(reverse("intelligence:evaluation")).status_code, (302, 403))

        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("intelligence:dataset_list")).status_code, 200)
        self.assertEqual(self.client.get(reverse("intelligence:evaluation")).status_code, 200)
        self.assertRedirects(
            self.client.post(reverse("intelligence:dataset_seed")),
            reverse("intelligence:dataset_list"),
        )
        self.assertRedirects(
            self.client.post(reverse("intelligence:evaluation_run")),
            reverse("intelligence:evaluation"),
        )


class ThreatGraphTests(TestCase):
    def setUp(self):
        self.user = make_user("graph-user")
        self.other = make_user("graph-other")
        self.staff = make_user("graph-staff", staff=True)

    def test_graph_builds_only_authorized_real_entities(self):
        from apps.risk_engine.constants import EvidenceSource, IndicatorCategory, RiskLevel, ScanType
        from apps.scanner.models import Evidence, Scan, ScanResult, ScanStatus

        my_scan = Scan.objects.create(
            user=self.user,
            scan_type=ScanType.URL,
            status=ScanStatus.COMPLETED,
            input_preview="http://phish-sbi-demo.tk/login",
        )
        res = ScanResult.objects.create(
            scan=my_scan,
            risk_score=72,
            risk_level=RiskLevel.CRITICAL,
            confidence=0.80,
            metadata={"urls_found": ["http://phish-sbi-demo.tk/login"], "registrable_domain": "phish-sbi-demo.tk"},
        )
        Evidence.objects.create(
            result=res,
            key="test-lookalike-1",
            category=IndicatorCategory.LOOKALIKE_DOMAIN,
            label="Lookalike SBI domain",
            severity="HIGH",
            weight=30,
            source=EvidenceSource.RULE,
        )

        other_scan = Scan.objects.create(
            user=self.other,
            scan_type=ScanType.UPI,
            status=ScanStatus.COMPLETED,
            input_preview="fraud@ybl",
        )
        ScanResult.objects.create(
            scan=other_scan,
            risk_score=65,
            risk_level=RiskLevel.HIGH,
            confidence=0.75,
            metadata={"upi_id": "fraud@ybl"},
        )

        graph = services.build_threat_graph(self.user)
        node_ids = {n["id"] for n in graph["nodes"]}
        self.assertIn(f"scan:{my_scan.reference_id}", node_ids)
        self.assertIn("domain:phish-sbi-demo.tk", node_ids)
        self.assertNotIn(f"scan:{other_scan.reference_id}", node_ids)

        staff_graph = services.build_threat_graph(self.staff)
        staff_ids = {n["id"] for n in staff_graph["nodes"]}
        self.assertIn(f"scan:{other_scan.reference_id}", staff_ids)

    def test_graph_views_require_login_and_return_json(self):
        self.assertEqual(self.client.get(reverse("intelligence:graph")).status_code, 302)
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse("intelligence:graph")).status_code, 200)
        resp = self.client.get(reverse("intelligence:graph_data"))
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertIn("summary", data)
