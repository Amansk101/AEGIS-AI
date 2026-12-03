"""The AEGIS AI central risk engine.

Usage::

    from apps.risk_engine.engine import RiskEngine

    assessment = RiskEngine().assess(
        evidence=[...],
        scan_type=ScanType.MESSAGE,
        analyzed=True,
    )

The engine never calls external services and never asks an LLM for a verdict:
the score comes only from deterministic evidence, and Gemini is used elsewhere
purely to explain that evidence in natural language.
"""

from __future__ import annotations

from .constants import IndicatorCategory, RiskLevel, ScanType
from .recommendations import build_recommendations
from .schema import Evidence, Indicator, RiskAssessment
from .scoring import (
    cap_level,
    compute_confidence,
    compute_score,
    deduplicate,
    get_max_score,
    get_thresholds,
    level_for_score,
    required_evidence_count,
)


def _build_indicator(item: Evidence) -> Indicator:
    return Indicator(
        category=item.category,
        label=item.label,
        detail=item.description,
        severity=item.severity,
    )


def _build_indicators(evidence: list[Evidence]) -> list[Indicator]:
    """One user-facing indicator per category, ordered by strongest weight."""
    grouped: dict[str, Evidence] = {}
    for item in evidence:
        current = grouped.get(item.category)
        if current is None or item.weight > current.weight:
            grouped[item.category] = item

    ordered = sorted(grouped.values(), key=lambda item: item.weight, reverse=True)
    return [_build_indicator(item) for item in ordered]


def _build_explanation(
    *,
    level: str,
    score: int,
    confidence: float,
    evidence: list[Evidence],
    scan_type: str,
    analyzed: bool,
) -> str:
    subject = str(dict(ScanType.choices).get(scan_type, "content"))

    if not analyzed:
        return (
            "AEGIS AI could not collect enough reliable evidence to reach a verdict for this "
            f"{subject.lower()}. Nothing in this result should be read as confirmation that the "
            "content is safe. Supply more complete input and analyse again."
        )

    if not evidence:
        return (
            f"No known fraud indicators were detected in this {subject.lower()}. Because no usable "
            f"evidence was raised, the engine assigned {level} with low confidence — absence of "
            "known indicators is not proof that content is safe."
        )

    distinct_categories = len({item.category for item in evidence})
    strongest = max(evidence, key=lambda item: item.weight)
    severity_word = {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "moderate",
        "LOW": "low",
        "INFO": "informational",
    }.get(strongest.severity, "notable")

    return (
        f"AEGIS AI identified {len(evidence)} independent indicator"
        f"{'' if len(evidence) == 1 else 's'} across {distinct_categories} categor"
        f"{'y' if distinct_categories == 1 else 'ies'} in this {subject.lower()}. "
        f"The strongest single signal was “{strongest.label}” ({severity_word} severity). "
        f"The distinct evidence weights total {score}/100, placing the content in the {level} band "
        f"(assessment confidence {int(round(confidence * 100))}%). A risk score expresses "
        "likelihood based on the supplied evidence; it is not proof that fraud has occurred, and "
        "a low score does not certify that content is safe."
    )


class RiskEngine:
    """Convert raw evidence into a consistent, explainable assessment."""

    def __init__(
        self,
        thresholds: dict[str, int] | None = None,
        max_score: int | None = None,
    ) -> None:
        self.thresholds = thresholds or get_thresholds()
        self.max_score = max_score if max_score is not None else get_max_score()

    # ------------------------------------------------------------------ #
    def assess(
        self,
        evidence: list[Evidence] | None = None,
        *,
        scan_type: str = ScanType.MESSAGE,
        analyzed: bool = True,
        limitations: list[str] | None = None,
        metadata: dict | None = None,
        recommendations: list[str] | None = None,
    ) -> RiskAssessment:
        """Produce the canonical AEGIS AI assessment object."""
        clean_evidence = deduplicate([item for item in (evidence or []) if item])
        assessment = RiskAssessment(
            evidence=clean_evidence,
            metadata=dict(metadata or {}),
        )
        assessment.extend_limitations(limitations or [])

        if not analyzed:
            assessment.risk_score = 0
            assessment.risk_level = RiskLevel.NEEDS_REVIEW
            assessment.confidence = 0.1
            assessment.indicators = []
            assessment.explanation = _build_explanation(
                level=RiskLevel.NEEDS_REVIEW,
                score=0,
                confidence=0.1,
                evidence=[],
                scan_type=scan_type,
                analyzed=False,
            )
            assessment.recommendations = (
                recommendations
                if recommendations is not None
                else build_recommendations([], RiskLevel.NEEDS_REVIEW)
            )
            assessment.add_limitation(
                "Result is NEEDS_REVIEW because the module could not obtain usable evidence."
            )
            return assessment

        raw_score = compute_score(clean_evidence, self.max_score)
        distinct_categories = len({item.category for item in clean_evidence})
        level = level_for_score(raw_score, self.thresholds)

        corroborated = required_evidence_count(distinct_categories, clean_evidence)
        if clean_evidence and not corroborated:
            assessment.add_limitation(
                "Only limited, non-corroborated evidence was available, so the verdict was "
                "deliberately restrained."
            )
        level = cap_level(level, clean_evidence, distinct_categories)

        confidence = compute_confidence(clean_evidence)
        if clean_evidence and len(clean_evidence) == 1:
            assessment.add_limitation(
                "A single indicator was detected. Treat this verdict as an early signal rather "
                "than a conclusion."
            )

        assessment.risk_score = raw_score
        assessment.risk_level = level
        assessment.confidence = confidence
        assessment.indicators = _build_indicators(clean_evidence)
        assessment.explanation = _build_explanation(
            level=level,
            score=raw_score,
            confidence=confidence,
            evidence=clean_evidence,
            scan_type=scan_type,
            analyzed=True,
        )
        assessment.recommendations = (
            recommendations
            if recommendations is not None
            else build_recommendations(clean_evidence, level)
        )

        if any(item.category == IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE for item in clean_evidence):
            assessment.add_limitation(
                "One or more external reputation providers were unreachable during this scan."
            )

        return assessment


def assess(
    evidence: list[Evidence] | None = None,
    *,
    scan_type: str = ScanType.MESSAGE,
    analyzed: bool = True,
    limitations: list[str] | None = None,
    metadata: dict | None = None,
    recommendations: list[str] | None = None,
) -> RiskAssessment:
    """Module-level convenience wrapper around :class:`RiskEngine`."""
    return RiskEngine().assess(
        evidence,
        scan_type=scan_type,
        analyzed=analyzed,
        limitations=limitations,
        metadata=metadata,
        recommendations=recommendations,
    )
