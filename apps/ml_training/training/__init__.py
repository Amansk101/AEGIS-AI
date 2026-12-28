"""Real ML training pipelines for AEGIS AI.

Every pipeline in this package performs an actual training cycle:
1. Load labelled records.
2. Deduplicate (exact payload hash) before splitting to prevent leakage.
3. Stratified train/validation/test split (or domain-based for URLs).
4. Train a scikit-learn estimator.
5. Evaluate on the held-out test set (accuracy, precision, recall, F1,
   ROC-AUC, PR-AUC, confusion matrix, per-class metrics, FPR/FNR).
6. Persist the fitted pipeline + metrics to an artifact via the registry.

No metrics are fabricated: if a metric cannot be computed it is left null.
"""

from .text import train_text_classifier
from .url import train_url_classifier
from .upi import train_upi_classifier

__all__ = ["train_text_classifier", "train_url_classifier", "train_upi_classifier"]
