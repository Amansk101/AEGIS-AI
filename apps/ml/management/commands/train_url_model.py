"""Train the URL phishing model (numeric URL features + classifier)."""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train a real URL phishing classifier on a labelled dataset."
    modality = Modality.URL
