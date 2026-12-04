"""Train the multimodal fusion model.

Each specialised model (URL, UPI, text, QR, image, voice, file) emits a threat
score; the multimodal model learns how to combine those per-modality scores into
a single fused risk signal. Training therefore consumes JSON records such as
``{"url_score": 0.92, "text_score": 0.88}`` (or rows carrying ``*_score``
columns). The fused score is advisory evidence only — the deterministic risk
engine remains the final verdict authority.
"""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train the multimodal fusion classifier on a labelled per-modality score dataset."
    modality = Modality.MULTIMODAL
