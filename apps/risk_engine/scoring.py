"""Deterministic scoring rules for the AEGIS AI central risk engine.

Design goals
------------
* **Deterministic** – the same evidence always produces the same score.
* **Explainable** – the score is the sum of distinct evidence weights.
* **De-duplicated** – repeated evidence never inflates the score.
* **Corroborated** – a single weak keyword can never produce a HIGH verdict.
* **Separated** – risk score and confidence are computed by different formulas.
"""

from __future__ import annotations

from collections import OrderedDict

from django.conf import settings

from .constants import RiskLevel
from .schema import WEAK_EVIDENCE_WEIGHT, Evidence
from .text import clamp

DEFAULT_THRESHOLDS = {
    "LOW": 19,
    "MEDIUM": 44,
    "HIGH": 69,
}


def get_thresholds() -> dict[str, int]:
    configured = getattr(settings, "RISK_THRESHOLDS", None) or {}
    thresholds = dict(DEFAULT_THRESHOLDS)
    thresholds.update({key: int(value) for key, value in configured.items() if key in thresholds})
    return thresholds


def get_max_score() -> int:
    return int(getattr(settings, "RISK_MAX_SCORE", 100))


def deduplicate(evidence: list[Evidence]) -> list[Evidence]:
    """Collapse evidence by ``key`` (and by category+label), keeping the strongest.

    The returned list keeps first-seen ordering so reports read naturally.
    """
    by_key: "OrderedDict[str, Evidence]" = OrderedDict()
    seen_category_labels: set[tuple[str, str]] = set()

    for item in evidence:
        if not item or not item.key:
            continue
        category_label = (item.category, item.label)
        existing = by_key.get(item.key)
        if existing is not None:
            # Same key seen again: keep the strongest weight, best confidence.
            if item.weight > existing.weight or item.confidence > existing.confidence:
                by_key[item.key] = Evidence(
                    key=existing.key,
                    category=existing.category,
                    label=existing.label,
                    description=existing.description,
                    weight=max(existing.weight, item.weight),
                    confidence=max(existing.confidence, item.confidence),
                    snippet=existing.snippet or item.snippet,
                    source=existing.source,
                    severity=existing.severity
                    if existing.weight >= item.weight
                    else item.severity,
                )
            continue
        if category_label in seen_category_labels:
            # A different rule already reported this exact indicator.
            continue
        seen_category_labels.add(category_label)
        by_key[item.key] = item

    return list(by_key.values())


def compute_score(evidence: list[Evidence], max_score: int | None = None) -> int:
    """Sum the distinct evidence weights, capped at the maximum score."""
    cap = max_score if max_score is not None else get_max_score()
    total = sum(item.weight for item in evidence)
    return int(min(cap, max(0, total)))


def required_evidence_count(distinct_categories: int, evidence: list[Evidence]) -> bool:
    """Corroboration guard: is there enough independent evidence for a verdict?

    A lone low-weight observation must not be escalated.
    """
    if not evidence:
        return False
    strong = [item for item in evidence if item.weight > WEAK_EVIDENCE_WEIGHT]
    if distinct_categories >= 2:
        return True
    if strong:
        return True
    # Only weak evidence: require at least two independent weak observations.
    return len(evidence) >= 2


def cap_level(level: str, evidence: list[Evidence], distinct_categories: int) -> str:
    """Apply corroboration ceilings so weak or single-theme evidence is not escalated."""
    if not evidence:
        return RiskLevel.NEEDS_REVIEW

    order = [
        RiskLevel.LOW,
        RiskLevel.MEDIUM,
        RiskLevel.HIGH,
        RiskLevel.CRITICAL,
    ]
    if level not in order:
        return level

    ceiling = RiskLevel.CRITICAL
    if distinct_categories == 1:
        # Everything came from a single indicator theme.
        ceiling = RiskLevel.HIGH
    if all(item.weight <= WEAK_EVIDENCE_WEIGHT for item in evidence):
        ceiling = RiskLevel.LOW if len(evidence) < 3 else RiskLevel.MEDIUM
    elif len(evidence) == 1 and evidence[0].weight <= WEAK_EVIDENCE_WEIGHT:
        ceiling = RiskLevel.LOW

    if order.index(level) > order.index(ceiling):
        return ceiling
    return level


def level_for_score(score: int, thresholds: dict[str, int] | None = None) -> str:
    limits = thresholds or get_thresholds()
    if score <= limits["LOW"]:
        return RiskLevel.LOW
    if score <= limits["MEDIUM"]:
        return RiskLevel.MEDIUM
    if score <= limits["HIGH"]:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def compute_confidence(evidence: list[Evidence]) -> float:
    """How certain AEGIS AI is about the assessment (never the same as the score).

    Confidence grows with the reliability of the individual observations, with
    the strength of the strongest signal, and with the number of *independent*
    indicator categories involved.
    """
    if not evidence:
        return 0.1

    strongest = max(evidence, key=lambda item: item.weight)
    base = max(item.confidence for item in evidence)
    severity_factor = clamp(strongest.weight / 45.0, 0.0, 1.0)
    distinct_categories = len({item.category for item in evidence})
    corroboration = clamp(0.75 + 0.25 * (distinct_categories - 1) / 3.0, 0.0, 1.0)
    volume = clamp(0.6 + 0.1 * (len(evidence) - 1), 0.0, 1.0)

    confidence = 0.30 + 0.62 * base * severity_factor * corroboration * volume
    return round(clamp(confidence, 0.05, 0.97), 3)
