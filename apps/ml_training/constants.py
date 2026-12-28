"""Shared enumerations for the ML training subsystem.

These deliberately mirror the vocabulary used by the rest of AEGIS AI
(RiskLevel, IndicatorCategory) where they overlap, so that ML predictions can
be folded into the central risk engine without translation layers.
"""

from __future__ import annotations

from django.db import models
from django.utils.translation import gettext_lazy as _


# ---------------------------------------------------------------------------
# Dataset
# ---------------------------------------------------------------------------
class Modality(models.TextChoices):
    TEXT = "TEXT", "Text / SMS / Email"
    URL = "URL", "URL / Phishing"
    UPI = "UPI", "UPI Fraud"
    IMAGE = "IMAGE", "Screenshot / Image"
    QR = "QR", "QR Code"
    VOICE = "VOICE", "Voice / Audio"
    FILE = "FILE", "Malicious File Metadata"
    MULTIMODAL = "MULTIMODAL", "Multimodal"


class DatasetStatus(models.TextChoices):
    UPLOADED = "UPLOADED", "Uploaded"
    VALIDATING = "VALIDATING", "Validating"
    VALID = "VALID", "Valid"
    INVALID = "INVALID", "Invalid"
    ARCHIVED = "ARCHIVED", "Archived"


class DataLabel(models.TextChoices):
    """Internal label schema. Dataset labels are mapped onto these."""

    BENIGN = "BENIGN", "Benign"
    PHISHING = "PHISHING", "Phishing"
    SCAM = "SCAM", "Scam"
    FRAUD = "FRAUD", "Fraud"
    MALICIOUS = "MALICIOUS", "Malicious"
    SUSPICIOUS = "SUSPICIOUS", "Suspicious"
    NEEDS_REVIEW = "NEEDS_REVIEW", "Needs Review"


# Friendly aliases accepted during import and mapped to the internal schema.
LABEL_ALIASES: dict[str, str] = {
    # benign / safe
    "benign": DataLabel.BENIGN,
    "safe": DataLabel.BENIGN,
    "legitimate": DataLabel.BENIGN,
    "ham": DataLabel.BENIGN,
    "normal": DataLabel.BENIGN,
    "clean": DataLabel.BENIGN,
    "0": DataLabel.BENIGN,
    "false": DataLabel.BENIGN,
    "no": DataLabel.BENIGN,
    # phishing
    "phishing": DataLabel.PHISHING,
    "phish": DataLabel.PHISHING,
    # scam
    "scam": DataLabel.SCAM,
    "spam": DataLabel.SCAM,
    "fraudulent": DataLabel.SCAM,
    # fraud
    "fraud": DataLabel.FRAUD,
    # malicious
    "malicious": DataLabel.MALICIOUS,
    "malware": DataLabel.MALICIOUS,
    "1": DataLabel.MALICIOUS,
    "true": DataLabel.MALICIOUS,
    "yes": DataLabel.MALICIOUS,
    # suspicious
    "suspicious": DataLabel.SUSPICIOUS,
    "susp": DataLabel.SUSPICIOUS,
    # needs review
    "needs_review": DataLabel.NEEDS_REVIEW,
    "needs review": DataLabel.NEEDS_REVIEW,
    "unknown": DataLabel.NEEDS_REVIEW,
    "unlabeled": DataLabel.NEEDS_REVIEW,
}


def normalise_label(raw: str) -> str | None:
    """Map a raw dataset label to the internal schema; None if unknown."""
    if raw is None:
        return None
    key = str(raw).strip().lower()
    if not key:
        return None
    return LABEL_ALIASES.get(key)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class ModelType(models.TextChoices):
    TEXT_CLASSIFIER = "TEXT_CLASSIFIER", "Text Classifier (TF-IDF + linear)"
    URL_CLASSIFIER = "URL_CLASSIFIER", "URL Phishing Classifier (features + tree)"
    UPI_CLASSIFIER = "UPI_CLASSIFIER", "UPI Fraud Classifier"
    IMAGE_CLASSIFIER = "IMAGE_CLASSIFIER", "Image / Screenshot Classifier"
    AUDIO_CLASSIFIER = "AUDIO_CLASSIFIER", "Voice / Audio Classifier"
    FILE_CLASSIFIER = "FILE_CLASSIFIER", "Malicious File Metadata Classifier"


class ModelBackend(models.TextChoices):
    SKLEARN = "sklearn", "scikit-learn"
    PYTORCH = "pytorch", "PyTorch (optional)"
    TENSORFLOW = "tensorflow", "TensorFlow (optional)"
    ENSEMBLE = "ensemble", "Ensemble"


class ModelStatus(models.TextChoices):
    TRAINING = "TRAINING", "Training"
    TRAINED = "TRAINED", "Trained"
    EVALUATED = "EVALUATED", "Evaluated"
    ACTIVE = "ACTIVE", "Active (production)"
    INACTIVE = "INACTIVE", "Inactive"
    FAILED = "FAILED", "Failed"
    ARCHIVED = "ARCHIVED", "Archived"


class TrainingJobStatus(models.TextChoices):
    QUEUED = "QUEUED", "Queued"
    RUNNING = "RUNNING", "Running"
    COMPLETED = "COMPLETED", "Completed"
    FAILED = "FAILED", "Failed"
    CANCELLED = "CANCELLED", "Cancelled"


# Map a model type to the scanner modality it serves.
MODEL_MODALITY: dict[str, str] = {
    ModelType.TEXT_CLASSIFIER: Modality.TEXT,
    ModelType.URL_CLASSIFIER: Modality.URL,
    ModelType.UPI_CLASSIFIER: Modality.UPI,
    ModelType.IMAGE_CLASSIFIER: Modality.IMAGE,
    ModelType.AUDIO_CLASSIFIER: Modality.VOICE,
    ModelType.FILE_CLASSIFIER: Modality.FILE,
}
