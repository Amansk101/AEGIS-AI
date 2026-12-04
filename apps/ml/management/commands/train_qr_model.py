"""Train the QR-code fraud model.

The QR scanner decodes the payload embedded in the code (a URL, a UPI URI or
free text) and classifies it with this model, so the training input is decoded
payload text. The payload is featurised by combining the URL and UPI feature
families so a single model can spot both phishing links and fraudulent
payment requests hidden inside a QR code.
"""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train the QR-code fraud classifier on a labelled decoded-payload dataset."
    modality = Modality.QR
