"""Train the screenshot/image scam model.

The screenshot scanner extracts text with OCR and classifies it with this
model, so the training input is OCR-extracted text (payloads may also be a
JSON object ``{"text": "..."}``). A dedicated vision backbone (PyTorch /
TensorFlow) is optional and not required; if OCR is unavailable at scan time
the screenshot result degrades to NEEDS_REVIEW rather than being guessed.
"""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train the screenshot/image scam classifier on a labelled OCR-text dataset."
    modality = Modality.IMAGE
