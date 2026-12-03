"""Detection modules that feed the central AEGIS AI risk engine.

Each module is a pure function of its input: it never touches the database,
never talks to the network unless an optional provider is explicitly
configured, and always returns a :class:`DetectionResult`. The caller
(:mod:`apps.scanner.services`) is responsible for persistence.

Every submodule is imported here so that ``detectors.ocr``, ``detectors.qr``
and ``detectors.voice`` always resolve for the service layer.
"""

from . import base, message, ocr, qr, reputation, upi, url, voice
from .base import DetectionResult

__all__ = [
    "DetectionResult",
    "base",
    "message",
    "ocr",
    "qr",
    "reputation",
    "upi",
    "url",
    "voice",
]
