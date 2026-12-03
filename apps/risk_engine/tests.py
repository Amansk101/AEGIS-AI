"""Tests for the deterministic AEGIS AI central risk engine.

These tests pin down the guarantees the specification makes about scoring:

* the same evidence always produces the same verdict (determinism);
* duplicated evidence never inflates the score (de-duplication);
* a single common/weak keyword can never produce a HIGH or CRITICAL verdict;
* risk score and confidence are computed by different formulas;
* unusable input yields NEEDS_REVIEW rather than a guessed verdict.
"""

from __future__ import annotations

from django.test import SimpleTestCase, override_settings

from apps.risk_engine.constants import IndicatorCategory, RiskLevel, ScanType
from apps.risk_engine.engine import RiskEngine, assess
from apps.risk_engine.schema import Evidence
from apps.risk_engine.scoring import (
    compute_confidence,
    compute_score,
    deduplicate,
    level_for_score,
)


def _evidence(key, category, severity="MEDIUM", weight=None, **kwargs):
    item = Evidence.of(
        key=key,
        category=category,
        label=kwargs.pop("label", key),
        description=kwargs.pop("description", "test evidence"),
        severity=severity,
        **kwargs,
    )
    if weight is not None:
        item = Evidence(
            key=item.key,
            category=item.category,
            label=item.label,
            description=item.description,
            weight=weight,
            confidence=item.confidence,
            snippet=item.snippet,
            source=item.source,
            severity=item.severity,
        )
    return item


class ScoringTests(SimpleTestCase):
    def test_severity_weights_are_stable(self):
        self.assertEqual(_evidence("a", IndicatorCategory.OTP_REQUEST, "CRITICAL").weight, 45)
        self.assertEqual(_evidence("a", IndicatorCategory.OTP_REQUEST, "HIGH").weight, 30)
        self.assertEqual(_evidence("a", IndicatorCategory.OTP_REQUEST, "MEDIUM").weight, 18)
        self.assertEqual(_evidence("a", IndicatorCategory.OTP_REQUEST, "LOW").weight, 8)
        self.assertEqual(_evidence("a", IndicatorCategory.OTP_REQUEST, "INFO").weight, 0)

    def test_level_bands(self):
        self.assertEqual(level_for_score(0), RiskLevel.LOW)
        self.assertEqual(level_for_score(19), RiskLevel.LOW)
        self.assertEqual(level_for_score(20), RiskLevel.MEDIUM)
        self.assertEqual(level_for_score(44), RiskLevel.MEDIUM)
        self.assertEqual(level_for_score(45), RiskLevel.HIGH)
        self.assertEqual(level_for_score(69), RiskLevel.HIGH)
        self.assertEqual(level_for_score(70), RiskLevel.CRITICAL)

    def test_score_is_capped_at_max(self):
        evidence = [
            _evidence(f"k{i}", IndicatorCategory.OTP_REQUEST, "CRITICAL")
            for i in range(6)
        ]
        # 6 x 45 = 270, must be capped at 100.
        self.assertEqual(compute_score(evidence), 100)

    def test_duplicate_keys_count_once(self):
        evidence = [
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
        ]
        deduped = deduplicate(evidence)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(compute_score(deduped), 45)

    def test_duplicate_category_and_label_collapse(self):
        evidence = [
            _evidence("rule_a", IndicatorCategory.URGENCY_PRESSURE, "LOW", label="Artificial urgency"),
            _evidence("rule_b", IndicatorCategory.URGENCY_PRESSURE, "LOW", label="Artificial urgency"),
        ]
        self.assertEqual(len(deduplicate(evidence)), 1)

    def test_confidence_is_independent_of_score(self):
        weak_many = [
            _evidence(f"w{i}", IndicatorCategory.CONTENT_ANOMALY, "LOW")
            for i in range(6)
        ]
        strong_one = [_evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL")]

        # A pile of weak evidence can score higher than one strong item...
        self.assertGreater(compute_score(weak_many), compute_score(strong_one))
        # ...yet a single reliable strong signal is more trustworthy.
        self.assertGreater(
            compute_confidence(strong_one),
            compute_confidence(weak_many),
        )


class EngineTests(SimpleTestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def test_determinism(self):
        evidence = [
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
            _evidence("kyc", IndicatorCategory.KYC_UPDATE_REQUEST, "HIGH"),
        ]
        first = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        second = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        self.assertEqual(first.risk_score, second.risk_score)
        self.assertEqual(first.risk_level, second.risk_level)
        self.assertEqual(first.confidence, second.confidence)

    def test_unanalysed_input_returns_needs_review(self):
        assessment = self.engine.assess([], scan_type=ScanType.SCREENSHOT, analyzed=False)
        self.assertEqual(assessment.risk_level, RiskLevel.NEEDS_REVIEW)
        self.assertEqual(assessment.risk_score, 0)
        self.assertFalse(assessment.is_actionable)
        self.assertFalse(assessment.indicators)
        self.assertTrue(assessment.limitations)

    def test_no_evidence_returns_needs_review(self):
        # Zero usable evidence is "insufficient evidence": the engine must not
        # dress it up as a confident verdict.
        assessment = self.engine.assess([], scan_type=ScanType.URL, analyzed=True)
        self.assertEqual(assessment.risk_level, RiskLevel.NEEDS_REVIEW)
        self.assertEqual(assessment.risk_score, 0)
        self.assertLessEqual(assessment.confidence, 0.2)

    def test_single_weak_keyword_never_escalates(self):
        assessment = self.engine.assess(
            [_evidence("urgency", IndicatorCategory.URGENCY_PRESSURE, "LOW")],
            scan_type=ScanType.MESSAGE,
        )
        self.assertEqual(assessment.risk_level, RiskLevel.LOW)
        self.assertLessEqual(assessment.risk_score, 19)

    def test_weak_evidence_is_ceilinged_at_medium(self):
        evidence = [
            _evidence(f"anomaly{i}", IndicatorCategory.CONTENT_ANOMALY, "LOW")
            for i in range(4)
        ]
        assessment = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        self.assertIn(assessment.risk_level, {RiskLevel.LOW, RiskLevel.MEDIUM})
        self.assertNotIn(assessment.risk_level, {RiskLevel.HIGH, RiskLevel.CRITICAL})

    def test_single_category_is_ceilinged_at_high(self):
        evidence = [
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
            _evidence("pin", IndicatorCategory.OTP_REQUEST, "CRITICAL", label="Second OTP rule"),
        ]
        assessment = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        # Same theme twice: strong, but not corroborated across categories.
        self.assertEqual(assessment.risk_level, RiskLevel.HIGH)
        self.assertNotEqual(assessment.risk_level, RiskLevel.CRITICAL)

    def test_corroborated_categories_can_reach_critical(self):
        evidence = [
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
            _evidence("pin", IndicatorCategory.PIN_REQUEST, "CRITICAL"),
        ]
        assessment = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        self.assertEqual(assessment.risk_level, RiskLevel.CRITICAL)
        self.assertGreaterEqual(assessment.risk_score, 70)

    def test_indicators_grouped_by_category(self):
        evidence = [
            _evidence("otp_a", IndicatorCategory.OTP_REQUEST, "HIGH", label="OTP mention"),
            _evidence("otp_b", IndicatorCategory.OTP_REQUEST, "CRITICAL", label="OTP demanded"),
        ]
        assessment = self.engine.assess(evidence, scan_type=ScanType.MESSAGE)
        self.assertEqual(len(assessment.indicators), 1)
        # The strongest observation for the category is the one surfaced.
        self.assertEqual(assessment.indicators[0].label, "OTP demanded")

    def test_assessment_serialises_to_documented_shape(self):
        assessment = self.engine.assess(
            [_evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL")],
            scan_type=ScanType.MESSAGE,
            metadata={"urls_found": []},
        )
        payload = assessment.as_dict()
        for key in (
            "risk_score",
            "risk_level",
            "confidence",
            "indicators",
            "evidence",
            "explanation",
            "recommendations",
            "limitations",
            "metadata",
        ):
            self.assertIn(key, payload)
        self.assertEqual(payload["risk_score"], assessment.risk_score)

    def test_reputation_unavailable_adds_limitation(self):
        assessment = self.engine.assess(
            [
                _evidence(
                    "rep",
                    IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE,
                    "INFO",
                )
            ],
            scan_type=ScanType.URL,
        )
        self.assertTrue(
            any("reputation providers" in item.lower() for item in assessment.limitations)
        )

    @override_settings(RISK_THRESHOLDS={"LOW": 5, "MEDIUM": 15, "HIGH": 40})
    def test_thresholds_are_configurable(self):
        # 18 points is LOW under the default bands (MEDIUM starts at 20), but
        # becomes HIGH once the operator lowers the thresholds.
        default_level = self.engine.assess(
            [_evidence("otp", IndicatorCategory.OTP_REQUEST, "MEDIUM")],
            scan_type=ScanType.MESSAGE,
        ).risk_level
        self.assertEqual(default_level, RiskLevel.LOW)

        configured_engine = RiskEngine()
        assessment = configured_engine.assess(
            [_evidence("otp", IndicatorCategory.OTP_REQUEST, "MEDIUM")],
            scan_type=ScanType.MESSAGE,
        )
        self.assertEqual(assessment.risk_score, 18)
        self.assertEqual(assessment.risk_level, RiskLevel.HIGH)

    def test_module_level_assess_wrapper(self):
        assessment = assess(
            [_evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL")],
            scan_type=ScanType.MESSAGE,
        )
        self.assertEqual(assessment.risk_score, 45)

    def test_exact_score_band_boundaries(self):
        self.assertEqual(level_for_score(0), RiskLevel.LOW)
        self.assertEqual(level_for_score(19), RiskLevel.LOW)
        self.assertEqual(level_for_score(20), RiskLevel.MEDIUM)
        self.assertEqual(level_for_score(44), RiskLevel.MEDIUM)
        self.assertEqual(level_for_score(45), RiskLevel.HIGH)
        self.assertEqual(level_for_score(69), RiskLevel.HIGH)
        self.assertEqual(level_for_score(70), RiskLevel.CRITICAL)
        self.assertEqual(level_for_score(100), RiskLevel.CRITICAL)

    def test_rogue_protocol_traces_all_agents_and_preserves_verdict(self):
        from apps.risk_engine.rogue import run_rogue_protocol

        evidence = [
            _evidence("otp", IndicatorCategory.OTP_REQUEST, "CRITICAL"),
            _evidence("upi", IndicatorCategory.UPI_COLLECT_REQUEST, "HIGH"),
        ]
        assessment = self.engine.assess(evidence, scan_type=ScanType.UPI)
        trace = run_rogue_protocol(
            scan_type=ScanType.UPI,
            evidence=evidence,
            metadata={"upi_id": "scam@ybl"},
            analyzed=True,
            assessment=assessment,
        )
        self.assertEqual(trace["protocol"], "ROGUE/1.0")
        self.assertTrue(trace["verdict_locked"])
        names = {a["agent"] for a in trace["agents"]}
        self.assertIn("Investigation Coordinator", names)
        self.assertIn("Threat Detection Agent", names)
        self.assertIn("Financial Fraud Agent", names)
        self.assertIn("Threat Intelligence Agent", names)
        self.assertIn("Evidence Analysis Agent", names)
        self.assertIn("Security Response Agent", names)
