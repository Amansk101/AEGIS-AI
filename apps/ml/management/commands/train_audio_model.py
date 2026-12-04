"""Train the voice-scam model.

The voice scanner transcribes audio (Whisper-compatible) and classifies the
transcript with this model, so the training input is speech transcripts
(payloads may also be a JSON object ``{"transcript": "..."}``). A dedicated
acoustic backbone is optional and not installed; without a transcript the
voice result degrades gracefully rather than being guessed.
"""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train the voice-scam classifier on a labelled transcript dataset."
    modality = Modality.VOICE
