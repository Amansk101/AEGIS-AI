"""The evidence / assessment data contracts used across AEGIS AI.

These are plain dataclasses (not Django models) so that the detection modules
can be unit-tested without touching the database.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .constants import EvidenceSource, IndicatorCategory, RiskLevel

# Severity weights. A single evidence item can never push the score above its
# own weight, which keeps the model explainable: the score is the sum of the
# *distinct* evidence weights (capped at 100).
SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 45,
    "HIGH": 30,
    "MEDIUM": 18,
    "LOW": 8,
    "INFO": 0,
}

# Evidence at or below this weight cannot on its own justify a HIGH verdict:
# a single common keyword is never enough.
WEAK_EVIDENCE_WEIGHT = SEVERITY_WEIGHTS["LOW"]


@dataclass(frozen=True)
class Evidence:
    """A single, deduplicatable observation.

    ``key`` is the deduplication identity: the same key observed twice is
    counted once (keeping the strongest weight), which prevents duplicated
    evidence from inflating the risk score.
    """

    key: str
    category: str
    label: str
    description: str
    weight: int
    confidence: float = 0.7
    snippet: str = ""
    source: str = EvidenceSource.RULE
    severity: str = "MEDIUM"

    def __post_init__(self) -> None:
        object.__setattr__(self, "confidence", max(0.0, min(1.0, float(self.confidence))))
        object.__setattr__(self, "weight", max(0, min(100, int(self.weight))))

    @classmethod
    def of(
        cls,
        key: str,
        category: str,
        label: str,
        description: str,
        severity: str = "MEDIUM",
        confidence: float = 0.7,
        snippet: str = "",
        source: str = EvidenceSource.RULE,
    ) -> "Evidence":
        weight = SEVERITY_WEIGHTS.get(severity.upper(), SEVERITY_WEIGHTS["MEDIUM"])
        return cls(
            key=key,
            category=category,
            label=label,
            description=description,
            weight=weight,
            confidence=confidence,
            snippet=snippet,
            source=source,
            severity=severity.upper(),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "category": self.category,
            "label": self.label,
            "description": self.description,
            "weight": self.weight,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "snippet": self.snippet,
            "source": self.source,
        }


@dataclass(frozen=True)
class Indicator:
    """A user-facing summary derived from one or more evidence items."""

    category: str
    label: str
    detail: str = ""
    severity: str = "MEDIUM"

    @property
    def category_label(self) -> str:
        try:
            return str(IndicatorCategory(self.category).label)
        except ValueError:
            return self.label

    def as_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "category_label": self.category_label,
            "label": self.label,
            "detail": self.detail,
            "severity": self.severity,
        }


@dataclass
class RiskAssessment:
    """The canonical AEGIS AI result object returned by the risk engine."""

    risk_score: int = 0
    risk_level: str = RiskLevel.NEEDS_REVIEW
    confidence: float = 0.0
    indicators: list[Indicator] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    explanation: str = ""
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ #
    @property
    def is_actionable(self) -> bool:
        return self.risk_level != RiskLevel.NEEDS_REVIEW

    @property
    def confidence_percent(self) -> int:
        return int(round(self.confidence * 100))

    def evidence_by_category(self) -> dict[str, list[Evidence]]:
        grouped: dict[str, list[Evidence]] = {}
        for item in self.evidence:
            grouped.setdefault(item.category, []).append(item)
        return grouped

    def as_dict(self) -> dict[str, Any]:
        """Serialisable shape documented in `API_DOCUMENTATION.md`."""
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "confidence": round(self.confidence, 3),
            "indicators": [indicator.as_dict() for indicator in self.indicators],
            "evidence": [item.as_dict() for item in self.evidence],
            "explanation": self.explanation,
            "recommendations": list(self.recommendations),
            "limitations": list(self.limitations),
            "metadata": dict(self.metadata),
        }

    def add_limitation(self, message: str) -> None:
        if message and message not in self.limitations:
            self.limitations.append(message)

    def extend_limitations(self, messages: Iterable[str]) -> None:
        for message in messages:
            self.add_limitation(message)
