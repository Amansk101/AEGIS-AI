"""Train the UPI fraud model (numeric UPI features + classifier)."""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train a real UPI fraud classifier on a labelled dataset."
    modality = Modality.UPI
