"""Train the malicious-file model.

The file scanner inspects file metadata (name, extension, MIME type and size)
without executing the sample. Training therefore consumes JSON metadata records
such as ``{"filename": "invoice.pdf.exe", "mime": "application/pdf", "size": 65536}``
(or rows carrying these columns) and learns the risk signals of dangerous
attachments — double extensions, executable/script types and MIME mismatches.
"""

from apps.ml.constants import Modality

from ._common import TrainingCommand


class Command(TrainingCommand):
    help = "Train the malicious-file classifier on a labelled file-metadata dataset."
    modality = Modality.FILE
