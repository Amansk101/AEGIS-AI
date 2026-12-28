"""Dataset import, validation and statistics.

The importer reads CSV, JSON, JSONL and TXT files (and ZIP bundles), maps
labels to the internal schema, detects duplicates / missing values / invalid
records, and stores normalised rows in ``DatasetRecord``. Invalid records are
kept for transparency but never used for training.

No user-supplied private data is ever imported here automatically — this
service is used only by staff for curated datasets.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from django.db import transaction

from .constants import Modality, normalise_label
from .models import Dataset, DatasetRecord, DatasetStatus, DatasetVersion

logger = logging.getLogger("aegis.ml")

# Recognised column header aliases for the input field.
TEXT_FIELDS = {"text", "message", "content", "body", "sms", "email", "input", "sample", "data"}
URL_FIELDS = {"url", "link", "address", "domain", "website"}
UPI_FIELDS = {"upi", "upi_id", "vpa", "handle", "payee"}
LABEL_FIELDS = {"label", "class", "category", "target", "result", "verdict", "is_scam", "is_fraud", "spam"}


@dataclass
class ImportReport:
    total: int = 0
    valid: int = 0
    invalid: int = 0
    duplicates: int = 0
    missing: int = 0
    errors: list[str] = field(default_factory=list)
    class_distribution: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "valid": self.valid,
            "invalid": self.invalid,
            "duplicates": self.duplicates,
            "missing": self.missing,
            "errors": self.errors[:50],
            "class_distribution": self.class_distribution,
        }


def _read_csv(content: bytes) -> list[dict]:
    text = content.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    return [dict(row) for row in reader]


def _read_json(content: bytes) -> list[dict]:
    text = content.decode("utf-8-sig", errors="replace")
    data = json.loads(text)
    if isinstance(data, dict):
        # Single record or a wrapper like {"records": [...]}
        for key in ("records", "data", "samples", "items"):
            if key in data and isinstance(data[key], list):
                return [r for r in data[key] if isinstance(r, dict)]
        return [data]
    return [r for r in data if isinstance(r, dict)]


def _read_jsonl(content: bytes) -> list[dict]:
    rows: list[dict] = []
    text = content.decode("utf-8-sig", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _read_txt(content: bytes, modality: str) -> list[dict]:
    """One sample per line. Optional ``<TAB>label`` suffix.

    Plain text files are assumed to contain one input per line. If a tab
    separates the input from a label, that label is used; otherwise the
    record is labelled NEEDS_REVIEW (imported but requires manual labeling).
    """
    text = content.decode("utf-8-sig", errors="replace")
    rows: list[dict] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if "\t" in line:
            payload, _, label = line.partition("\t")
            rows.append({"text": payload.strip(), "label": label.strip()})
        else:
            rows.append({"text": line.strip()})
    return rows


def _parse_records(content: bytes, filename: str, modality: str) -> list[dict]:
    suffix = Path(filename).suffix.lower()
    if suffix == ".csv":
        return _read_csv(content)
    if suffix == ".json":
        return _read_json(content)
    if suffix == ".jsonl":
        return _read_jsonl(content)
    if suffix == ".txt":
        return _read_txt(content, modality)
    raise ValueError(f"Unsupported file type: {suffix}")


def _pick_field(row: dict, candidates: set[str]) -> str:
    lower = {k.lower(): v for k, v in row.items()}
    for key in candidates:
        if key in lower and lower[key] not in (None, ""):
            return str(lower[key])
    return ""


def _extract_payload(row: dict, modality: str) -> str:
    if modality == Modality.URL:
        return _pick_field(row, URL_FIELDS | TEXT_FIELDS)
    if modality == Modality.UPI:
        return _pick_field(row, UPI_FIELDS | TEXT_FIELDS)
    # TEXT, IMAGE (ocr text), VOICE (transcript), FILE (filename/text metadata)
    return _pick_field(row, TEXT_FIELDS | URL_FIELDS | UPI_FIELDS)


def _extract_label(row: dict) -> str:
    raw = _pick_field(row, LABEL_FIELDS)
    if not raw:
        # Some datasets use a numeric flag column.
        for key in ("is_scam", "is_fraud", "is_phishing", "spam", "label"):
            if key in row and row[key] not in (None, ""):
                raw = str(row[key])
                break
    return raw


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """Extract a ZIP safely (no path traversal), return the list of data files."""
    extracted: list[Path] = []
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            name = member.filename
            # Reject absolute paths and traversal attempts.
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            target = (dest_dir / name).resolve()
            if not str(target).startswith(str(dest_dir.resolve())):
                continue
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as dst:
                dst.write(src.read())
            extracted.append(target)
    return extracted


@transaction.atomic
def import_dataset_file(
    dataset: Dataset,
    file_path: Path,
    *,
    filename: str | None = None,
    version_label: str = "v1",
    max_records: int = 200_000,
) -> DatasetVersion:
    """Import a single file (or ZIP) into a new DatasetVersion."""
    filename = filename or file_path.name
    dataset.status = DatasetStatus.VALIDATING
    dataset.save(update_fields=["status"])

    report = ImportReport()
    version = DatasetVersion.objects.create(
        dataset=dataset, version=version_label, notes=f"Imported from {filename}"
    )

    rows: list[dict] = []
    suffix = Path(filename).suffix.lower()
    if suffix == ".zip":
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            extracted = _safe_extract_zip(file_path, Path(tmp))
            for path in extracted:
                if path.suffix.lower() in {".csv", ".json", ".jsonl", ".txt"}:
                    try:
                        rows.extend(_parse_records(path.read_bytes(), path.name, dataset.modality))
                    except Exception as exc:  # pragma: no cover
                        report.errors.append(f"{path.name}: {exc}")
    else:
        rows = _parse_records(file_path.read_bytes(), filename, dataset.modality)

    if len(rows) > max_records:
        report.errors.append(f"Dataset exceeds {max_records} records; truncated.")
        rows = rows[:max_records]

    seen_hashes: set[str] = set()
    records: list[DatasetRecord] = []

    for row in rows:
        report.total += 1
        payload = _extract_payload(row, dataset.modality)
        raw_label = _extract_label(row)
        label = normalise_label(raw_label) if raw_label else None

        if not payload or not payload.strip():
            report.missing += 1
            report.invalid += 1
            report.errors.append(f"Row {report.total}: empty input")
            continue

        if not label:
            report.invalid += 1
            report.errors.append(f"Row {report.total}: invalid or missing label '{raw_label}'")
            # Store as invalid record for transparency.
            ph = DatasetRecord.hash_payload(payload)
            records.append(
                DatasetRecord(
                    dataset_version=version,
                    payload=payload[:10000],
                    label=normalise_label(raw_label) or "NEEDS_REVIEW",
                    is_valid=False,
                    error=f"invalid label: {raw_label}"[:200],
                    payload_hash=ph,
                )
            )
            continue

        ph = DatasetRecord.hash_payload(payload)
        if ph in seen_hashes:
            report.duplicates += 1
            continue
        seen_hashes.add(ph)

        report.class_distribution[label] = report.class_distribution.get(label, 0) + 1
        report.valid += 1
        records.append(
            DatasetRecord(
                dataset_version=version,
                payload=payload[:10000],
                label=label,
                is_valid=True,
                payload_hash=ph,
            )
        )

    if records:
        DatasetRecord.objects.bulk_create(records, batch_size=2000)

    version.record_count = report.valid
    version.class_distribution = report.class_distribution
    version.save(update_fields=["record_count", "class_distribution"])

    dataset.record_count = report.total
    dataset.valid_count = report.valid
    dataset.invalid_count = report.invalid
    dataset.duplicate_count = report.duplicates
    dataset.missing_value_count = report.missing
    dataset.class_distribution = report.class_distribution
    dataset.size_bytes = file_path.stat().st_size if file_path.exists() else 0
    dataset.error_log = report.errors[:100]
    dataset.status = DatasetStatus.VALID if report.valid > 0 else DatasetStatus.INVALID
    dataset.save()

    logger.info(
        "Dataset %s import: total=%d valid=%d invalid=%d duplicates=%d",
        dataset.name, report.total, report.valid, report.invalid, report.duplicates,
    )
    return version


def load_labeled_records(version: DatasetVersion) -> list[tuple[str, str]]:
    """Return ``[(payload, label)]`` for valid, labelled records in a version."""
    return list(
        DatasetRecord.objects.filter(dataset_version=version, is_valid=True)
        .exclude(label="NEEDS_REVIEW")
        .values_list("payload", "label")
    )
