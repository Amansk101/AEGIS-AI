"""Voice scam intelligence: speech-to-text plus transcript analysis.

AEGIS AI transcribes speech and analyses the *language* for scam patterns. It
performs no speaker identification and makes no claim to detect voice cloning.
"""

from __future__ import annotations

import logging

from django.conf import settings

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import word_count

from .base import DetectionResult

logger = logging.getLogger("aegis.voice")

MIN_TRANSCRIPT_WORDS = 8


def _with_faster_whisper(audio_path: str) -> str:
    try:
        from faster_whisper import WhisperModel  # type: ignore
    except ImportError:
        return ""
    try:
        model = WhisperModel(
            getattr(settings, "WHISPER_MODEL_SIZE", "base"),
            device="cpu",
            compute_type="int8",
        )
        segments, _info = model.transcribe(audio_path, beam_size=1)
        return " ".join(segment.text.strip() for segment in segments).strip()
    except Exception:  # pragma: no cover - model download or decode failure
        logger.warning("faster-whisper transcription failed")
        return ""


def _with_openai_whisper(audio_path: str) -> str:
    try:
        import whisper  # type: ignore
    except ImportError:
        return ""
    try:
        model = whisper.load_model(getattr(settings, "WHISPER_MODEL_SIZE", "base"))
        result = model.transcribe(audio_path)
        return (result.get("text") or "").strip()
    except Exception:  # pragma: no cover
        logger.warning("openai-whisper transcription failed")
        return ""


def transcribe(audio_path: str) -> tuple[str, str]:
    """Return ``(transcript, engine_name)``; engine is empty when unavailable."""
    if not getattr(settings, "WHISPER_ENABLED", True):
        return "", ""

    text = _with_faster_whisper(audio_path)
    if text:
        return text, "faster-whisper"

    text = _with_openai_whisper(audio_path)
    if text:
        return text, "whisper"

    return "", ""


def analyse_voice(audio_path: str) -> DetectionResult:
    """Transcribe an audio clip; the caller analyses the transcript next."""
    result = DetectionResult()
    transcript, engine = transcribe(audio_path)

    if not engine:
        result.analyzed = False
        result.add_limitation(
            "No speech-to-text engine is installed in this deployment, so the recording could not "
            "be transcribed."
        )
        result.add(
            Evidence.of(
                key="transcription_unavailable",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="Transcription unavailable",
                description="The platform could not transcribe this recording. No verdict is issued.",
                severity="INFO",
                confidence=0.3,
                source=EvidenceSource.SYSTEM,
            )
        )
        return result

    words = word_count(transcript)
    result.metadata["transcription_engine"] = engine
    result.metadata["transcript_word_count"] = words

    if words < MIN_TRANSCRIPT_WORDS:
        result.analyzed = False
        result.add_limitation(
            "The recording contained too little speech to analyse. Upload a longer or clearer clip, "
            "or type the transcript in manually."
        )
        result.add(
            Evidence.of(
                key="transcript_too_short",
                category=IndicatorCategory.TRANSCRIPT_QUALITY,
                label="Transcript too short",
                description=f"Only {words} word(s) were transcribed, which is not enough for a reliable analysis.",
                severity="LOW",
                confidence=0.5,
                source=EvidenceSource.TRANSCRIPT,
            )
        )
        result.metadata["transcript"] = transcript[:4000]
        return result

    result.metadata["transcript"] = transcript[:4000]
    result.add_limitation(
        "Speech recognition can mishear words, especially names, numbers and accents. "
        "Review the transcript and correct it if the verdict looks wrong."
    )
    result.add_limitation(
        "AEGIS AI analyses the words spoken. It does not identify speakers and does not detect "
        "synthetic or cloned voices."
    )
    return result
