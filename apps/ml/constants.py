"""Enumerations for the ML training subsystem.

These are shared by the models, the training pipeline, the inference layer and
the dashboard so that every layer speaks the same vocabulary.
"""

from django.db import models
from django.utils.translation import gettext_lazy as _


class Modality(models.TextChoices):
    """The specialised model families AEGIS AI trains.

    One modality maps to one model family; the orchestrator picks the right model
    for a given input instead of forcing everything through a single model.
    """

    TEXT = "TEXT", _("Text / SMS / Email scam")
    URL = "URL", _("URL phishing")
    UPI = "UPI", _("UPI fraud")
    IMAGE = "IMAGE", _("Screenshot / image scam")
    QR = "QR", _("QR code fraud")
    VOICE = "VOICE", _("Voice scam")
    FILE = "FILE", _("Malicious file metadata")
    MULTIMODAL = "MULTIMODAL", _("Multimodal scam analysis")


# Modalities that currently have a fully implemented real training pipeline.
# IMAGE and VOICE are trained on OCR-extracted text and speech transcripts
# respectively (a dedicated vision/acoustic backbone is optional and not
# required); FILE trains on JSON file metadata and MULTIMODAL on the vector of
# sub-model signals.
IMPLEMENTED_MODALITIES = {
    Modality.TEXT,
    Modality.URL,
    Modality.UPI,
    Modality.IMAGE,
    Modality.QR,
    Modality.VOICE,
    Modality.FILE,
    Modality.MULTIMODAL,
}


class DatasetStatus(models.TextChoices):
    DRAFT = "DRAFT", _("Draft")
    IMPORTING = "IMPORTING", _("Importing")
    READY = "READY", _("Ready")
    ERROR = "ERROR", _("Import error")
    ARCHIVED = "ARCHIVED", _("Archived")


class DatasetLabel(models.TextChoices):
    """Internal, canonical label schema.

    Uploaded datasets may use their own labels; they are mapped onto this schema
    through an explicit, recorded mapping — invalid values are never silently
    coerced.
    """

    BENIGN = "BENIGN", _("Benign")
    PHISHING = "PHISHING", _("Phishing")
    SCAM = "SCAM", _("Scam")
    FRAUD = "FRAUD", _("Fraud")
    MALICIOUS = "MALICIOUS", _("Malicious")
    SUSPICIOUS = "SUSPICIOUS", _("Suspicious")
    NEEDS_REVIEW = "NEEDS_REVIEW", _("Needs review")


# Internal labels that count as a positive (threat) class for training.
THREAT_LABELS = {
    DatasetLabel.PHISHING,
    DatasetLabel.SCAM,
    DatasetLabel.FRAUD,
    DatasetLabel.MALICIOUS,
    DatasetLabel.SUSPICIOUS,
}

# Accepted aliases when mapping a dataset's own labels onto the schema.
LABEL_ALIASES = {
    "BENIGN": DatasetLabel.BENIGN,
    "LEGITIMATE": DatasetLabel.BENIGN,
    "LEGIT": DatasetLabel.BENIGN,
    "SAFE": DatasetLabel.BENIGN,
    "HAM": DatasetLabel.BENIGN,
    "NORMAL": DatasetLabel.BENIGN,
    "0": DatasetLabel.BENIGN,
    "FALSE": DatasetLabel.BENIGN,
    "PHISHING": DatasetLabel.PHISHING,
    "PHISH": DatasetLabel.PHISHING,
    "PHISHING_URL": DatasetLabel.PHISHING,
    "SCAM": DatasetLabel.SCAM,
    "SPAM": DatasetLabel.SCAM,
    "FRAUD": DatasetLabel.FRAUD,
    "FRAUDULENT": DatasetLabel.FRAUD,
    "MALICIOUS": DatasetLabel.MALICIOUS,
    "MALWARE": DatasetLabel.MALICIOUS,
    "MALICIOUS_URL": DatasetLabel.MALICIOUS,
    "SUSPICIOUS": DatasetLabel.SUSPICIOUS,
    "UNKNOWN": DatasetLabel.SUSPICIOUS,
    "NEEDS_REVIEW": DatasetLabel.NEEDS_REVIEW,
    "REVIEW": DatasetLabel.NEEDS_REVIEW,
    "1": DatasetLabel.SCAM,
    "TRUE": DatasetLabel.SCAM,
}


class ModelType(models.TextChoices):
    TFIDF_LOGREG = "TFIDF_LOGREG", _("TF-IDF + Logistic Regression")
    TFIDF_LINEAR_SVM = "TFIDF_LINEAR_SVM", _("TF-IDF + Linear SVM")
    MULTINOMIAL_NB = "MULTINOMIAL_NB", _("Multinomial Naive Bayes")
    RANDOM_FOREST = "RANDOM_FOREST", _("Random Forest")
    GRADIENT_BOOSTING = "GRADIENT_BOOSTING", _("Gradient Boosting")
    LOGREG_NUMERIC = "LOGREG_NUMERIC", _("Logistic Regression (numeric features)")


# Which model types are meaningful for each modality.
MODEL_TYPES_BY_MODALITY = {
    Modality.TEXT: {
        ModelType.TFIDF_LOGREG,
        ModelType.TFIDF_LINEAR_SVM,
        ModelType.MULTINOMIAL_NB,
    },
    Modality.URL: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
    Modality.UPI: {
        ModelType.RANDOM_FOREST,
        ModelType.LOGREG_NUMERIC,
        ModelType.GRADIENT_BOOSTING,
    },
    Modality.IMAGE: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
    Modality.QR: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
    Modality.VOICE: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
    Modality.FILE: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
    Modality.MULTIMODAL: {
        ModelType.RANDOM_FOREST,
        ModelType.GRADIENT_BOOSTING,
        ModelType.LOGREG_NUMERIC,
    },
}

DEFAULT_MODEL_TYPE = {
    Modality.TEXT: ModelType.TFIDF_LOGREG,
    Modality.URL: ModelType.RANDOM_FOREST,
    Modality.UPI: ModelType.RANDOM_FOREST,
    Modality.IMAGE: ModelType.RANDOM_FOREST,
    Modality.QR: ModelType.RANDOM_FOREST,
    Modality.VOICE: ModelType.RANDOM_FOREST,
    Modality.FILE: ModelType.RANDOM_FOREST,
    Modality.MULTIMODAL: ModelType.RANDOM_FOREST,
}


class ModelStatus(models.TextChoices):
    CANDIDATE = "CANDIDATE", _("Candidate (trained, not active)")
    ACTIVE = "ACTIVE", _("Active (in production)")
    RETIRED = "RETIRED", _("Retired")
    FAILED = "FAILED", _("Failed validation")


class TrainingStatus(models.TextChoices):
    QUEUED = "QUEUED", _("Queued")
    RUNNING = "RUNNING", _("Running")
    COMPLETED = "COMPLETED", _("Completed")
    FAILED = "FAILED", _("Failed")
    CANCELLED = "CANCELLED", _("Cancelled")


# Metrics a candidate model must reach before it can be promoted to ACTIVE.
# Configurable through settings.ML_ACTIVATION_THRESHOLDS.
DEFAULT_ACTIVATION_THRESHOLDS = {
    "min_precision": 0.80,
    "min_recall": 0.60,
    "min_f1": 0.70,
    "max_false_positive_rate": 0.20,
    "min_training_rows": 800,
    "min_test_rows": 200,
    "min_test_samples_per_class": 75,
    "min_dataset_samples_per_class": 500,
}
