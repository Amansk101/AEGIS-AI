"""Inference: turn a trained model's output into real risk-engine evidence.

This module is the bridge between the ML subsystem and the deterministic risk
engine. It never decides a verdict on its own: a model prediction becomes one
:class:`~apps.risk_engine.schema.Evidence` item (with the model name and version
recorded) that the central engine weighs alongside every other signal.

When no trained model is active for a modality, this module returns *nothing*
and records a limitation, so the scanner transparently falls back to the
deterministic rules instead of inventing an AI confidence (spec §17).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from django.conf import settings

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence

from . import registry
from .constants import Modality
from .models import MLModel
from .training import positive_scores

logger = logging.getLogger("aegis.ml.inference")

#: A model score at or above this is surfaced as ML evidence.
DECISION_THRESHOLD = float(getattr(settings, "ML_DECISION_THRESHOLD", 0.5))

# Quick mapping from scanner scan types onto a model modality.
SCAN_TYPE_MODALITY = {
    "MESSAGE": Modality.TEXT,
    "SCREENSHOT": Modality.IMAGE,
    "VOICE": Modality.VOICE,
    "URL": Modality.URL,
    "UPI": Modality.UPI,
    "QR": Modality.QR,
}


@dataclass
class Prediction:
    """The outcome of scoring one or more samples with a modality model."""

    modality: str
    available: bool
    reason: str = ""
    label: str = ""
    # Kept for metadata compatibility; this is an uncalibrated classifier score,
    # not a statistically calibrated probability.
    threat_probability: float = 0.0
    model_name: str = ""
    model_version: str = ""
    model_type: str = ""
    metrics: dict = field(default_factory=dict)
    sample_count: int = 0

    @property
    def model_label(self) -> str:
        if not self.model_name:
            return ""
        return f"{self.model_name} {self.model_version}"

    def as_metadata(self) -> dict:
        return {
            "available": self.available,
            "reason": self.reason,
            "label": self.label,
            "threat_score": round(self.threat_probability, 4),
            "threat_probability": round(self.threat_probability, 4),
            "model": self.model_label,
            "model_type": self.model_type,
            "samples": self.sample_count,
            "metrics": {
                key: self.metrics.get(key)
                for key in ("accuracy", "precision", "recall", "f1", "roc_auc")
            },
        }


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def is_ready(modality: str) -> bool:
    model = registry.active_model(modality)
    return bool(model and not registry.activation_quality_blocks(model))


def active_summary() -> list[dict]:
    """A compact view of which modality has an active model (for dashboards)."""
    summary = []
    for modality in Modality.values:
        model = registry.active_model(modality)
        blocks = registry.activation_quality_blocks(model) if model else []
        summary.append(
            {
                "modality": modality,
                "label": str(dict(Modality.choices)[modality]),
                "model": model,
                "available": bool(model and not blocks),
                "unavailable_reason": "; ".join(blocks),
            }
        )
    return summary


def predict(modality: str, samples: list[str]) -> Prediction:
    """Score ``samples`` with the active model for ``modality``.

    Always returns a :class:`Prediction`; ``available`` is ``False`` when no
    trained model is deployed, in which case no evidence is produced.
    """
    clean = [str(sample) for sample in (samples or []) if str(sample or "").strip()]
    if not clean:
        return Prediction(modality=modality, available=False, reason="No analysable content was supplied.")

    model: MLModel | None = registry.active_model(modality)
    if model is None:
        return Prediction(
            modality=modality,
            available=False,
            reason=(
                f"No trained {modality.lower()} model is currently active, so no machine-learning "
                "evidence was produced. Deterministic rules were used."
            ),
        )
    quality_blocks = registry.activation_quality_blocks(model)
    if quality_blocks:
        return Prediction(
            modality=modality,
            available=False,
            reason=(
                f"The active {modality.lower()} model is not eligible for production inference: "
                + "; ".join(quality_blocks)
            ),
            model_name=model.name,
            model_version=model.version,
            model_type=model.model_type,
            metrics=dict(model.metrics or {}),
        )
    if not registry.artifact_available(model):
        return Prediction(
            modality=modality,
            available=False,
            reason=(
                f"The active {modality.lower()} model ({model.name} {model.version}) failed its "
                "integrity check and was skipped."
            ),
        )

    try:
        pipeline = registry.load_pipeline(model)
        scores = positive_scores(pipeline, clean)
    except Exception as exc:  # noqa: BLE001 - never break a scan because of ML
        logger.exception("Inference failed for modality %s", modality)
        return Prediction(
            modality=modality,
            available=False,
            reason=f"The {modality.lower()} model could not be executed: {exc}",
        )

    peak = float(max(scores)) if len(scores) else 0.0
    label = "threat" if peak >= DECISION_THRESHOLD else "benign"
    return Prediction(
        modality=modality,
        available=True,
        label=label,
        threat_probability=peak,
        model_name=model.name,
        model_version=model.version,
        model_type=model.model_type,
        metrics=dict(model.metrics or {}),
        sample_count=len(clean),
    )


# --------------------------------------------------------------------------- #
# Evidence construction
# --------------------------------------------------------------------------- #
_THREAT_CATEGORY = {
    Modality.URL: IndicatorCategory.SUSPICIOUS_URL,
    Modality.TEXT: IndicatorCategory.CONTENT_ANOMALY,
    Modality.UPI: IndicatorCategory.OTHER,
    Modality.IMAGE: IndicatorCategory.SCREENSHOT_INCONSISTENCY,
    Modality.VOICE: IndicatorCategory.CONTENT_ANOMALY,
    Modality.QR: IndicatorCategory.QR_PAYMENT_PAYLOAD,
    Modality.FILE: IndicatorCategory.DANGEROUS_FILE_EXTENSION,
    Modality.MULTIMODAL: IndicatorCategory.OTHER,
}


def _severity_for(score: float) -> str:
    if score >= 0.90:
        return "HIGH"
    if score >= 0.75:
        return "MEDIUM"
    return "LOW"


def evidence_from_prediction(prediction: Prediction) -> list[Evidence]:
    """Convert a :class:`Prediction` into one evidence item (or none)."""
    if not prediction.available:
        return []

    key = f"ml:{prediction.modality.lower()}:{prediction.label}"
    model_label = prediction.model_label
    score = prediction.threat_probability

    if prediction.label == "threat":
        severity = _severity_for(score)
        return [
            Evidence.of(
                key=key,
                category=_THREAT_CATEGORY.get(prediction.modality, IndicatorCategory.OTHER),
                label=f"{prediction.modality.title()} model flagged this as a threat",
                description=(
                    f"The active {prediction.modality.lower()} machine-learning model "
                    f"({model_label}) produced a threat score of {score * 100:.0f}/100. "
                    "This score is not a calibrated probability. "
                    "This is statistical evidence and is weighed by the risk engine alongside the "
                    "deterministic rules — it does not, on its own, decide the verdict."
                ),
                severity=severity,
                confidence=0.5,
                source=EvidenceSource.ML_MODEL,
            )
        ]

    # A benign prediction is recorded transparently as informational evidence.
    return [
        Evidence.of(
            key=key,
            category=IndicatorCategory.CONTENT_ANOMALY,
            label=f"{prediction.modality.title()} model found no fraud pattern",
            description=(
                f"The active {prediction.modality.lower()} machine-learning model ({model_label}) "
                f"produced a threat score of {score * 100:.0f}/100. This uncalibrated score is "
                "not a probability and is not a guarantee of safety."
            ),
            severity="INFO",
            confidence=0.5,
            source=EvidenceSource.ML_MODEL,
        )
    ]


def analyse(modality: str, samples: list[str]) -> tuple[list[Evidence], dict, list[str]]:
    """Return ``(evidence, metadata, limitations)`` for a modality prediction.

    Safe to call for every scan: when no model is active it returns empty
    evidence plus a clear limitation.
    """
    try:
        prediction = predict(modality, samples)
    except Exception:  # noqa: BLE001 - a scan must never fail because of ML
        logger.exception("Unexpected ML inference error for modality %s", modality)
        return [], {"ml": {"available": False, "reason": "inference error"}}, [
            "The machine-learning layer could not run for this scan; only deterministic rules "
            "were applied."
        ]

    evidence = evidence_from_prediction(prediction)
    # The "no model active" case is surfaced through metadata for the report's
    # AI panel rather than as a generic limitation, to avoid cluttering every
    # scan with the same note. A genuine execution failure does raise a
    # limitation so it is never silently hidden.
    limitations: list[str] = []
    if not prediction.available and prediction.reason.startswith("The"):
        if "could not be executed" in prediction.reason or "validate" in prediction.reason:
            limitations.append(prediction.reason)
    return evidence, {"ml_prediction": prediction.as_metadata()}, limitations
