"""Train the text / SMS / email scam model (TF-IDF + classifier)."""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train a real text/SMS/email scam classifier on a labelled dataset."
    modality = Modality.TEXT
