"""QR code decoding and payload classification.

Decoding happens locally, on the server, using a library that is present in the
environment. If no decoder is available the module returns
``analyzed=False`` and the engine returns NEEDS_REVIEW — AEGIS AI never guesses
what a QR code might contain.
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence

from .base import DetectionResult
from .upi import analyse_upi_payload
from .url import analyse_url

logger = logging.getLogger("aegis.qr")


def _decode_with_opencv(image_path: str) -> str:
    try:
        import cv2  # type: ignore
    except ImportError:
        return ""
    try:
        image = cv2.imread(image_path)
        if image is None:
            return ""
        detector = cv2.QRCodeDetector()
        data, _points, _straight = detector.detectAndDecode(image)
        return (data or "").strip()
    except Exception:  # pragma: no cover - decoder failures are reported, not raised
        logger.warning("OpenCV QR decode failed")
        return ""


def _decode_with_pyzbar(image_path: str) -> str:
    try:
        from pyzbar.pyzbar import decode  # type: ignore
        from PIL import Image
    except ImportError:
        return ""
    try:
        with Image.open(image_path) as image:
            results = decode(image)
        return results[0].data.decode("utf-8", "ignore").strip() if results else ""
    except Exception:  # pragma: no cover
        logger.warning("pyzbar QR decode failed")
        return ""


def decode_qr(image_path: str) -> tuple[str, str]:
    """Return ``(payload, decoder_name)``; payload is empty when undecodable."""
    payload = _decode_with_opencv(image_path)
    if payload:
        return payload, "opencv"
    payload = _decode_with_pyzbar(image_path)
    if payload:
        return payload, "pyzbar"
    return "", ""


def analyse_qr(image_path: str) -> DetectionResult:
    """Decode a QR image and classify what it contains."""
    result = DetectionResult()
    payload, decoder = decode_qr(image_path)

    if not decoder:
        result.analyzed = False
        result.add_limitation(
            "No QR decoding library is available in this deployment, so the code could not be read."
        )
        result.add(
            Evidence.of(
                key="qr_decoder_unavailable",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="QR decoder unavailable",
                description="The platform could not read this QR image. No verdict is issued.",
                severity="INFO",
                confidence=0.3,
                source=EvidenceSource.SYSTEM,
            )
        )
        return result

    if not payload:
        result.analyzed = False
        result.add_limitation(
            "No QR code was detected in the image, or the code was too damaged to decode."
        )
        result.add(
            Evidence.of(
                key="qr_not_detected",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="No readable QR code found",
                description="The image did not contain a decodable QR code.",
                severity="INFO",
                confidence=0.4,
                source=EvidenceSource.DECODER,
            )
        )
        return result

    result.metadata["qr_payload"] = payload[:500]
    result.metadata["qr_decoder"] = decoder

    lowered = payload.lower()

    if lowered.startswith("upi://"):
        inner = analyse_upi_payload(payload)
        result.extend(inner.evidence)
        result.limitations.extend(inner.limitations)
        result.metadata.update({k: v for k, v in inner.metadata.items()})
        return result

    if lowered.startswith(("http://", "https://")):
        inner = analyse_url(payload, check_reputation=False)
        result.extend(inner.evidence)
        result.limitations.extend(inner.limitations)
        result.metadata.update(inner.metadata)
        result.add(
            Evidence.of(
                key="qr_contains_link",
                category=IndicatorCategory.OPAQUE_QR_PAYLOAD,
                label="QR code opens a website",
                description=(
                    "The code resolves to a web address. Treat it with the same caution as a "
                    "link received in a message — scanning it is equivalent to visiting it."
                ),
                severity="LOW",
                confidence=0.6,
                snippet=payload[:200],
                source=EvidenceSource.DECODER,
            )
        )
        return result

    host = urlsplit(payload).netloc
    if host:
        result.metadata["qr_host"] = host

    result.add(
        Evidence.of(
            key="qr_opaque_payload",
            category=IndicatorCategory.OPAQUE_QR_PAYLOAD,
            label="QR code contains unstructured data",
            description=(
                "The code does not contain a payment request or a web address, so it could not be "
                "classified. Only scan codes from a source you trust."
            ),
            severity="LOW",
            confidence=0.5,
            snippet=payload[:200],
            source=EvidenceSource.DECODER,
        )
    )
    return result
