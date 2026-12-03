"""Case export and helper services."""

from __future__ import annotations

import json

from django.utils import timezone

from .models import InvestigationCase


def build_case_json(case: InvestigationCase) -> bytes:
    """Serialize an investigation case, linked scans, and analyst notes to JSON."""
    scans_data = []
    for scan in case.scans.select_related("result").order_by("-created_at"):
        res = getattr(scan, "result", None)
        scans_data.append(
            {
                "reference_id": scan.reference_id,
                "scan_type": scan.scan_type,
                "status": scan.status,
                "input_preview": scan.input_preview,
                "created_at": scan.created_at.isoformat(),
                "risk_score": res.risk_score if res else None,
                "risk_level": res.risk_level if res else None,
            }
        )

    notes_data = [
        {
            "author": note.author.username if note.author else "deleted",
            "content": note.content,
            "created_at": note.created_at.isoformat(),
        }
        for note in case.notes.select_related("author").order_by("created_at")
    ]

    payload = {
        "schema_version": "aegis-case/1.0",
        "exported_at": timezone.now().isoformat(),
        "case": {
            "reference_id": case.reference_id,
            "owner": case.owner.username,
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "priority": case.priority,
            "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
        },
        "linked_scans": scans_data,
        "notes": notes_data,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
