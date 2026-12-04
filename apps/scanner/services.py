"""Scan orchestration.

This module is the only place that writes scan records. Every user-facing
scanner (message, URL, screenshot, UPI, QR, voice) funnels through
:func:`_complete_scan`, which guarantees that:

* every submission is persisted with an auditable reference id;
* the verdict always comes from the central risk engine;
* raw artefacts are never stored in the database (only masked previews);
* the owner is notified and the action is audit-logged.
"""

from __future__ import annotations

import hashlib
import logging

from django.conf import settings
from django.core.files.uploadedfile import UploadedFile as DjangoUploadedFile
from django.db import transaction
from django.utils import timezone

from apps.audit.services import AuditAction, log_action
from apps.ml.constants import Modality
from apps.notifications.services import notify_scan_completed
from apps.risk_engine.constants import RiskLevel, ScanType
from apps.risk_engine.engine import RiskEngine
from apps.risk_engine.rogue import run_rogue_protocol
from apps.risk_engine.text import compact_whitespace, mask_digits

from . import detectors
from .detectors.base import DetectionResult
from .models import Evidence as EvidenceRow
from .models import Scan, ScanFeedback, ScanResult, ScanStatus, UploadedFile

logger = logging.getLogger("aegis.scanner")

PREVIEW_LIMIT = 600
TOP_INDICATOR_LIMIT = 3


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def build_preview(value: str, limit: int = PREVIEW_LIMIT) -> str:
    """A masked, truncated copy of user input safe to persist and display."""
    if not value:
        return ""
    cleaned = compact_whitespace(value)
    return mask_digits(cleaned)[:limit]


def hash_text(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8", "ignore")).hexdigest()


def _resolve_ml_route(candidates) -> tuple[str, list[str] | None]:
    """Pick the machine-learning route for a scan.

    ``candidates`` is an ordered list of ``(modality, samples)`` pairs. The first
    candidate whose model is trained, active and passes its integrity check wins.
    If none is ready the first candidate is returned anyway, so the report still
    explains why no ML evidence was produced — the scan always falls back to the
    deterministic rules rather than inventing an AI confidence (spec §17).
    """
    pairs = [(modality, samples) for modality, samples in candidates if modality and samples]
    if not pairs:
        return "", None
    try:
        from apps.ml.inference import is_ready
    except Exception:  # pragma: no cover - ML must never break a scan
        return pairs[0]
    for modality, samples in pairs:
        try:
            if is_ready(modality):
                return modality, samples
        except Exception:  # pragma: no cover
            continue
    return pairs[0]


def _build_summary(assessment, scan_type: str) -> str:
    subject = str(dict(ScanType.choices).get(scan_type, "Content"))
    if assessment.risk_level == RiskLevel.NEEDS_REVIEW:
        return f"{subject}: no verdict — evidence was insufficient."
    if not assessment.indicators:
        return f"{subject}: {assessment.risk_level} ({assessment.risk_score}/100) — no indicators found."
    top = ", ".join(indicator.label for indicator in assessment.indicators[:TOP_INDICATOR_LIMIT])
    return f"{subject}: {assessment.risk_level} ({assessment.risk_score}/100) — {top}"[:300]


def _finalise(
    scan: Scan,
    detection: DetectionResult,
    *,
    ml_modality: str = "",
    ml_samples: list[str] | None = None,
) -> Scan:
    """Run the central engine, persist everything and notify the owner."""
    # Cross-check the artefacts against the database-backed threat intelligence
    # store. Only administrator-verified indicators ever contribute here.
    try:
        from apps.intelligence.services import build_known_indicator_evidence

        detection.evidence.extend(
            build_known_indicator_evidence(detection.metadata, scan.input_preview)
        )
    except Exception:  # pragma: no cover - intelligence lookups must never break a scan
        logger.exception("Threat intelligence lookup failed for scan %s", scan.reference_id)

    # Contribute machine-learning evidence when a trained model is deployed for
    # the relevant modality. The ML prediction is one evidence item among many;
    # it never decides the verdict on its own (the central engine does).
    if ml_modality and ml_samples:
        try:
            from apps.ml.inference import analyse as ml_analyse

            ml_evidence, ml_metadata, ml_limitations = ml_analyse(ml_modality, ml_samples)
            detection.evidence.extend(ml_evidence)
            detection.metadata.update(ml_metadata)
            for limitation in ml_limitations:
                detection.add_limitation(limitation)
        except Exception:  # pragma: no cover - ML must never break a scan
            logger.exception("Machine-learning evidence failed for scan %s", scan.reference_id)

    assessment = RiskEngine().assess(
        detection.evidence,
        scan_type=scan.scan_type,
        analyzed=detection.analyzed,
        limitations=detection.limitations,
        metadata=detection.metadata,
    )
    rogue_trace = run_rogue_protocol(
        scan_type=scan.scan_type,
        evidence=detection.evidence,
        metadata=detection.metadata,
        analyzed=detection.analyzed,
        assessment=assessment,
    )
    persisted_metadata = dict(assessment.metadata)
    persisted_metadata["rogue_trace"] = rogue_trace

    with transaction.atomic():
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = timezone.now()
        scan.save(update_fields=["status", "completed_at"])

        ScanResult.objects.update_or_create(
            scan=scan,
            defaults={
                "risk_score": assessment.risk_score,
                "risk_level": assessment.risk_level,
                "confidence": assessment.confidence,
                "explanation": assessment.explanation,
                "summary": _build_summary(assessment, scan.scan_type),
                "indicators": [indicator.as_dict() for indicator in assessment.indicators],
                "recommendations": list(assessment.recommendations),
                "limitations": list(assessment.limitations),
                "metadata": persisted_metadata,
            },
        )
        result = scan.result
        EvidenceRow.objects.filter(result=result).delete()
        EvidenceRow.objects.bulk_create(
            [
                EvidenceRow(
                    result=result,
                    key=item.key[:120],
                    category=item.category,
                    label=item.label[:160],
                    description=item.description,
                    weight=item.weight,
                    severity=item.severity,
                    confidence=item.confidence,
                    snippet=item.snippet[:280],
                    source=item.source,
                    order=index,
                )
                for index, item in enumerate(assessment.evidence[:60])
            ]
        )

    try:
        notify_scan_completed(scan.user, scan, assessment.risk_level, assessment.risk_score)
    except Exception:  # pragma: no cover - notifications must not break a scan
        logger.exception("Failed to create notification for scan %s", scan.reference_id)

    log_action(
        AuditAction.SCAN_COMPLETED,
        actor=scan.user,
        target_type="Scan",
        target_id=scan.reference_id,
        description=f"{scan.get_scan_type_display()} completed with {assessment.risk_level}",
        metadata={
            "scan_type": scan.scan_type,
            "risk_level": assessment.risk_level,
            "risk_score": assessment.risk_score,
            "evidence_count": len(assessment.evidence),
        },
    )
    return scan


def _new_scan(user, scan_type: str, *, label: str = "", preview: str = "", source_value: str = "") -> Scan:
    scan = Scan.objects.create(
        user=user,
        scan_type=scan_type,
        status=ScanStatus.PENDING,
        label=label[:160],
        input_preview=build_preview(preview),
        input_hash=hash_text(source_value or preview),
    )
    log_action(
        AuditAction.SCAN_CREATED,
        actor=user,
        target_type="Scan",
        target_id=scan.reference_id,
        description=f"{scan.get_scan_type_display()} submitted",
        metadata={"scan_type": scan_type},
    )
    return scan


def _store_upload(user, scan: Scan, uploaded: DjangoUploadedFile, kind: str) -> UploadedFile:
    uploaded.seek(0)
    digest = hashlib.sha256()
    size = 0
    for chunk in uploaded.chunks():
        digest.update(chunk)
        size += len(chunk)
    uploaded.seek(0)

    retention_days = int(getattr(settings, "AEGIS_UPLOAD_RETENTION_DAYS", 30) or 0)
    expires_at = timezone.now() + timezone.timedelta(days=retention_days) if retention_days else None

    return UploadedFile.objects.create(
        user=user,
        scan=scan,
        kind=kind,
        file=uploaded,
        original_name=(uploaded.name or "")[:255],
        content_type=(getattr(uploaded, "content_type", "") or "")[:120],
        size_bytes=size,
        sha256=digest.hexdigest(),
        expires_at=expires_at,
    )


# --------------------------------------------------------------------------- #
# public entry points
# --------------------------------------------------------------------------- #
def run_message_scan(user, text: str, *, label: str = "") -> Scan:
    scan = _new_scan(user, ScanType.MESSAGE, label=label, preview=text, source_value=text)
    detection = detectors.message.analyse_message(text)
    if not label:
        scan.label = build_preview(text, 60)
    return _finalise(scan, detection, ml_modality=Modality.TEXT, ml_samples=[text])


def run_url_scan(user, url: str, *, label: str = "") -> Scan:
    scan = _new_scan(user, ScanType.URL, label=label or url[:160], preview=url, source_value=url)
    detection = detectors.url.analyse_url(url, check_reputation=True)
    return _finalise(scan, detection, ml_modality=Modality.URL, ml_samples=[url])


def run_upi_scan(user, *, upi_id: str = "", context: str = "", label: str = "") -> Scan:
    preview = " ".join(part for part in (upi_id, context) if part)
    scan = _new_scan(
        user,
        ScanType.UPI,
        label=label or (upi_id or "UPI request analysis")[:160],
        preview=preview,
        source_value=preview,
    )
    detection = detectors.upi.analyse_upi(upi_id, context_text=context)
    record = f"{upi_id} || {context}".strip(" |") if context else upi_id
    return _finalise(scan, detection, ml_modality=Modality.UPI, ml_samples=[record])


def run_screenshot_scan(
    user,
    image: DjangoUploadedFile,
    *,
    corrected_text: str = "",
    label: str = "",
) -> Scan:
    scan = _new_scan(
        user,
        ScanType.SCREENSHOT,
        label=label or (image.name or "Screenshot")[:160],
        preview=corrected_text or (image.name or ""),
        source_value=corrected_text or (image.name or ""),
    )
    _store_upload(user, scan, image, UploadedFile.Kind.IMAGE)

    if corrected_text.strip():
        # The user corrected the OCR output; analyse their text verbatim.
        extraction = DetectionResult(metadata={"ocr_corrected_by_user": True})
    else:
        extraction = detectors.ocr.analyse_screenshot(scan.files.first().file.path)

    if not extraction.analyzed:
        detection = extraction
        analyzed_text = ""
    else:
        analyzed_text = corrected_text.strip() or extraction.metadata.get("extracted_text", "")
        analysis = detectors.message.analyse_message(analyzed_text)
        analysis.metadata.update(extraction.metadata)
        analysis.metadata["analyzed_text_source"] = "user_corrected" if corrected_text.strip() else "ocr"
        detection = analysis
    ml_modality, ml_samples = (
        _resolve_ml_route(
            [(Modality.IMAGE, [analyzed_text]), (Modality.TEXT, [analyzed_text])]
        )
        if analyzed_text
        else ("", None)
    )
    return _finalise(scan, detection, ml_modality=ml_modality, ml_samples=ml_samples)


def run_qr_scan(user, image: DjangoUploadedFile, *, label: str = "") -> Scan:
    scan = _new_scan(
        user,
        ScanType.QR,
        label=label or (image.name or "QR code")[:160],
        preview=image.name or "",
        source_value=image.name or "",
    )
    _store_upload(user, scan, image, UploadedFile.Kind.IMAGE)
    detection = detectors.qr.analyse_qr(scan.files.first().file.path)

    # A QR payload is routed to the model that fits its content. The dedicated QR
    # model (trained on decoded payloads) is preferred; if it is not deployed the
    # scan degrades to the URL model for links or the text model for everything
    # else (text / UPI / opaque payloads), and finally to plain rules.
    urls_found = list(detection.metadata.get("urls_found") or [])
    payload = str(detection.metadata.get("qr_payload") or "").strip()
    ml_modality, ml_samples = _resolve_ml_route(
        [
            (Modality.QR, [payload]),
            (Modality.URL, urls_found[:5]),
            (Modality.TEXT, [payload]),
        ]
    )
    return _finalise(scan, detection, ml_modality=ml_modality, ml_samples=ml_samples)


def run_voice_scan(
    user,
    audio: DjangoUploadedFile,
    *,
    corrected_transcript: str = "",
    label: str = "",
) -> Scan:
    scan = _new_scan(
        user,
        ScanType.VOICE,
        label=label or (audio.name or "Voice recording")[:160],
        preview=corrected_transcript or (audio.name or ""),
        source_value=corrected_transcript or (audio.name or ""),
    )
    _store_upload(user, scan, audio, UploadedFile.Kind.AUDIO)

    if corrected_transcript.strip():
        extraction = DetectionResult(metadata={"transcript_corrected_by_user": True})
    else:
        extraction = detectors.voice.analyse_voice(scan.files.first().file.path)

    if not extraction.analyzed:
        detection = extraction
        analyzed_text = ""
    else:
        analyzed_text = corrected_transcript.strip() or extraction.metadata.get("transcript", "")
        analysis = detectors.message.analyse_message(analyzed_text)
        analysis.metadata.update(extraction.metadata)
        analysis.metadata["analyzed_text_source"] = (
            "user_corrected" if corrected_transcript.strip() else "transcript"
        )
        if corrected_transcript.strip():
            analysis.add_limitation(
                "This analysis used the transcript you supplied rather than automatic speech "
                "recognition."
            )
        detection = analysis
    ml_modality, ml_samples = (
        _resolve_ml_route(
            [(Modality.VOICE, [analyzed_text]), (Modality.TEXT, [analyzed_text])]
        )
        if analyzed_text
        else ("", None)
    )
    return _finalise(scan, detection, ml_modality=ml_modality, ml_samples=ml_samples)


def reanalyse_scan(user, scan: Scan, text: str) -> Scan:
    """Re-run the analysis on a scan using user-corrected text (owner only)."""
    if scan.user_id != getattr(user, "pk", None):
        raise PermissionError("You do not have access to this scan.")
    detection = detectors.message.analyse_message(text)
    detection.metadata["reanalysed"] = True
    detection.metadata["analyzed_text_source"] = "user_corrected"
    scan.input_preview = build_preview(text)
    scan.input_hash = hash_text(text)
    scan.save(update_fields=["input_preview", "input_hash"])
    return _finalise(scan, detection, ml_modality=Modality.TEXT, ml_samples=[text])


def delete_scan(user, scan: Scan) -> None:
    if scan.user_id != getattr(user, "pk", None) and not getattr(user, "is_staff", False):
        raise PermissionError("You do not have access to this scan.")
    reference = scan.reference_id
    for stored in scan.files.all():
        try:
            stored.delete()
        except Exception:  # pragma: no cover - best-effort blob cleanup
            logger.warning("Could not delete upload for scan %s", reference)
    scan.delete()
    log_action(
        AuditAction.SCAN_DELETED,
        actor=user,
        target_type="Scan",
        target_id=reference,
        description="Scan deleted by owner",
        metadata={"deleted": True},
    )


def record_feedback(user, scan: Scan, verdict: str, note: str = "") -> ScanFeedback:
    """Persist user feedback without automatically modifying the engine or indicators."""
    if scan.user_id != getattr(user, "pk", None) and not getattr(user, "is_staff", False):
        raise PermissionError("You do not have access to this scan.")

    feedback, _ = ScanFeedback.objects.update_or_create(
        scan=scan,
        user=user,
        defaults={
            "verdict": verdict,
            "note": (note or "").strip()[:400],
        },
    )
    log_action(
        AuditAction.SCAN_FEEDBACK,
        actor=user,
        target_type="Scan",
        target_id=scan.reference_id,
        description=f"Detection feedback recorded: {verdict}",
        metadata={"verdict": verdict},
    )
    return feedback
