"""Screenshot OCR extraction.

OCR quality is a first-class concern: when the extracted text is too short or
too noisy, the module reports ``analyzed=False`` (the engine then returns
NEEDS_REVIEW and the UI invites the user to correct the text) instead of
analysing garbage.
"""

from __future__ import annotations

import logging

from django.conf import settings

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import word_count

from .base import DetectionResult

logger = logging.getLogger("aegis.ocr")

# Below this many characters the extraction is treated as unusable.
MIN_OCR_CHARS = 20


def _with_tesseract(image_path: str) -> str:
    try:
        import pytesseract  # type: ignore
        from PIL import Image
    except ImportError:
        return ""
    command = getattr(settings, "TESSERACT_CMD", "")
    if command:
        pytesseract.pytesseract.tesseract_cmd = command
    try:
        with Image.open(image_path) as image:
            return pytesseract.image_to_string(image) or ""
    except Exception:  # pragma: no cover - binary missing or unreadable image
        logger.warning("Tesseract OCR failed")
        return ""


def _with_easyocr(image_path: str) -> str:
    try:
        import easyocr  # type: ignore
    except ImportError:
        return ""
    try:
        reader = easyocr.Reader(["en"], gpu=False, verbose=False)
        lines = reader.readtext(image_path, detail=0, paragraph=True)
        return "\n".join(str(line) for line in lines)
    except Exception:  # pragma: no cover
        logger.warning("EasyOCR extraction failed")
        return ""


def extract_text(image_path: str) -> tuple[str, str]:
    """Return ``(text, engine_name)``; engine is empty when OCR is unavailable."""
    preferred = (getattr(settings, "OCR_ENGINE", "auto") or "auto").lower()

    order = ["tesseract", "easyocr"] if preferred == "auto" else [preferred]
    for engine in order:
        if engine == "tesseract":
            text = _with_tesseract(image_path)
        elif engine == "easyocr":
            text = _with_easyocr(image_path)
        else:
            continue
        if text.strip():
            return text, engine
    return "", ""


def analyse_screenshot(image_path: str) -> DetectionResult:
    """Extract text from a screenshot; the caller analyses that text next."""
    result = DetectionResult()
    text, engine = extract_text(image_path)

    if not engine:
        result.analyzed = False
        result.add_limitation(
            "No OCR engine is configured or available in this deployment, so the screenshot "
            "could not be read."
        )
        result.add(
            Evidence.of(
                key="ocr_engine_unavailable",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="OCR engine unavailable",
                description="The platform could not read text from this image. No verdict is issued.",
                severity="INFO",
                confidence=0.3,
                source=EvidenceSource.SYSTEM,
            )
        )
        return result

    cleaned = "\n".join(line.strip() for line in text.splitlines() if line.strip())
    result.metadata["ocr_engine"] = engine
    result.metadata["ocr_character_count"] = len(cleaned)
    result.metadata["ocr_word_count"] = word_count(cleaned)

    if len(cleaned) < MIN_OCR_CHARS:
        result.analyzed = False
        result.add_limitation(
            "Very little text could be read from the image. Re-upload a sharper, "
            "less cropped screenshot or type the text in manually."
        )
        result.add(
            Evidence.of(
                key="ocr_low_quality",
                category=IndicatorCategory.OCR_QUALITY,
                label="Low text yield from image",
                description=(
                    f"Only {len(cleaned)} characters could be extracted, which is not enough for a "
                    "reliable analysis."
                ),
                severity="LOW",
                confidence=0.5,
                source=EvidenceSource.OCR,
            )
        )
        result.metadata["extracted_text"] = cleaned[:4000]
        return result

    if len(cleaned) < 60:
        result.add(
            Evidence.of(
                key="ocr_limited_text",
                category=IndicatorCategory.OCR_QUALITY,
                label="Limited text extracted",
                description="The extracted text is short, so the analysis may have missed context.",
                severity="LOW",
                confidence=0.5,
                source=EvidenceSource.OCR,
            )
        )
        result.add_limitation(
            "The screenshot yielded only a small amount of text; treat this result with caution."
        )

    result.metadata["extracted_text"] = cleaned[:4000]
    return result
