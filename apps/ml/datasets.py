"""Dataset import, validation and statistics.

Supported inputs (spec §2): CSV, JSON, JSONL, TXT and ZIP archives. Everything
here is *strict*: a record whose label cannot be mapped onto the internal schema
is stored as invalid and never silently converted into a training sample.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import zipfile
from urllib.parse import urlsplit

from django.conf import settings
from django.db import transaction

from apps.risk_engine.text import UPI_ID_RE

from .constants import LABEL_ALIASES, DatasetLabel, DatasetStatus, Modality
from .models import Dataset, DatasetRecord

logger = logging.getLogger("aegis.ml.datasets")

SUPPORTED_EXTENSIONS = {".csv", ".json", ".jsonl", ".ndjson", ".txt", ".zip"}

# Columns we look for when the file has a header (case-insensitive).
TEXT_COLUMN_CANDIDATES = ("text", "content", "message", "url", "input", "body", "sample", "data")
LABEL_COLUMN_CANDIDATES = ("label", "class", "target", "category", "is_scam", "y")

MAX_RECORDS = int(getattr(settings, "ML_MAX_DATASET_RECORDS", 200_000))
MAX_CONTENT_LENGTH = int(getattr(settings, "ML_MAX_RECORD_LENGTH", 20_000))


class DatasetImportError(Exception):
    """Raised when a dataset file cannot be parsed at all."""


def resolve_label(raw: str) -> DatasetLabel | None:
    """Map an arbitrary label string onto the internal schema, or ``None``."""
    if raw is None:
        return None
    key = str(raw).strip().upper().replace(" ", "_").replace("-", "_")
    if not key:
        return None
    if key in DatasetLabel.values:
        return DatasetLabel(key)
    return LABEL_ALIASES.get(key)


def _validate_content(modality: str, content: str) -> str:
    """Return an error string when the content is unusable, else ``""``."""
    text = (content or "").strip()
    if not text:
        return "empty content"
    if len(text) > MAX_CONTENT_LENGTH:
        return f"content exceeds {MAX_CONTENT_LENGTH} characters"
    if modality == Modality.URL:
        raw = text if "://" in text else f"http://{text}"
        host = urlsplit(raw).hostname
        if not host:
            return "URL has no parseable host"
    elif modality == Modality.UPI:
        upi_id = text.split("||", 1)[0].strip()
        if not UPI_ID_RE.fullmatch(upi_id):
            return "UPI record does not match handle@provider"
    return ""


# --------------------------------------------------------------------------- #
# Parsers – each yields (content, raw_label) pairs
# --------------------------------------------------------------------------- #
def _parse_csv(data: str, *, text_column: str, label_column: str, default_label: str):
    reader = csv.reader(io.StringIO(data))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return
    header = [cell.strip().lower() for cell in rows[0]]
    has_header = any(cell in TEXT_COLUMN_CANDIDATES or cell in LABEL_COLUMN_CANDIDATES for cell in header)
    text_idx, label_idx = 0, (1 if len(header) > 1 else None)
    if has_header:
        for i, name in enumerate(header):
            if text_column and name == text_column.lower():
                text_idx = i
            elif not text_column and name in TEXT_COLUMN_CANDIDATES:
                text_idx = i
            if label_column and name == label_column.lower():
                label_idx = i
            elif not label_column and name in LABEL_COLUMN_CANDIDATES:
                label_idx = i
        body = rows[1:]
    else:
        body = rows
    for row in body:
        if not row:
            continue
        content = row[text_idx] if text_idx < len(row) else ""
        raw_label = row[label_idx] if (label_idx is not None and label_idx < len(row)) else default_label
        yield content, raw_label


def _parse_json(data: str, *, text_column: str, label_column: str, default_label: str):
    try:
        payload = json.loads(data)
    except json.JSONDecodeError as exc:
        raise DatasetImportError(f"Invalid JSON: {exc}") from exc
    records = payload if isinstance(payload, list) else payload.get("data", []) if isinstance(payload, dict) else []
    for item in records:
        if isinstance(item, dict):
            content = _first_present(item, text_column, TEXT_COLUMN_CANDIDATES)
            raw_label = _first_present(item, label_column, LABEL_COLUMN_CANDIDATES) or default_label
            yield content, raw_label
        else:
            yield str(item), default_label


def _parse_jsonl(data: str, *, text_column: str, label_column: str, default_label: str):
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            yield line, default_label
            continue
        if isinstance(item, dict):
            content = _first_present(item, text_column, TEXT_COLUMN_CANDIDATES)
            raw_label = _first_present(item, label_column, LABEL_COLUMN_CANDIDATES) or default_label
            yield content, raw_label
        else:
            yield str(item), default_label


def _parse_txt(data: str, *, default_label: str):
    for line in data.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        # Convention: "LABEL<TAB>content" when a tab is present.
        if "\t" in line:
            raw_label, _, content = line.partition("\t")
            yield content, raw_label
        else:
            yield line, default_label


def _first_present(item: dict, preferred: str, candidates) -> str:
    if preferred and preferred in item:
        return str(item[preferred])
    lowered = {str(k).lower(): v for k, v in item.items()}
    for key in candidates:
        if key in lowered:
            return str(lowered[key])
    # Also try the first string value as content.
    for value in item.values():
        if isinstance(value, str):
            return value
    return ""


def _extract_from_zip(raw: bytes, *, text_column: str, label_column: str, default_label: str):
    """Safely read a manifest (csv/json/jsonl/txt) from a ZIP archive.

    Guards against path traversal by refusing ``..`` segments and absolute
    paths. Images/audio archives without a manifest are reported as awaiting a
    structured manifest rather than being guessed at.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise DatasetImportError("The uploaded file is not a valid ZIP archive.") from exc

    manifest_name = None
    for info in archive.infolist():
        name = info.filename
        if name.startswith("/") or ".." in name.split("/"):
            continue  # traversal attempt – ignore
        if info.is_dir():
            continue
        if name.lower().endswith((".csv", ".json", ".jsonl", ".ndjson", ".txt")):
            manifest_name = name
            break

    if manifest_name is None:
        raise DatasetImportError(
            "ZIP archive contains no CSV/JSON/JSONL/TXT manifest. Structured manifests are "
            "required so labels can be validated; unstructured image/audio archives are recorded "
            "as awaiting a manifest."
        )

    manifest = archive.read(manifest_name).decode("utf-8", "ignore")
    if manifest_name.lower().endswith(".csv"):
        return list(_parse_csv(manifest, text_column=text_column, label_column=label_column, default_label=default_label))
    if manifest_name.lower().endswith((".jsonl", ".ndjson")):
        return list(_parse_jsonl(manifest, text_column=text_column, label_column=label_column, default_label=default_label))
    if manifest_name.lower().endswith(".json"):
        return list(_parse_json(manifest, text_column=text_column, label_column=label_column, default_label=default_label))
    return list(_parse_txt(manifest, default_label=default_label))


# --------------------------------------------------------------------------- #
# Import pipeline
# --------------------------------------------------------------------------- #
@transaction.atomic
def import_dataset(
    dataset: Dataset,
    *,
    text_column: str = "",
    label_column: str = "",
    default_label: str = "",
) -> Dataset:
    """Parse the dataset's uploaded file into validated :class:`DatasetRecord` rows.

    Returns the updated dataset. On failure the dataset is marked ERROR and the
    reason is stored — the function never raises to the caller for parse errors.
    """
    dataset.status = DatasetStatus.IMPORTING
    dataset.save(update_fields=["status", "updated_at"])

    filename = (dataset.original_filename or "").lower()
    extension = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""

    try:
        dataset.upload.open("rb")
        raw = dataset.upload.read()
    except Exception as exc:  # noqa: BLE001 - surface a friendly error instead of crashing
        return _fail(dataset, f"Could not read the uploaded file: {exc}")
    finally:
        try:
            dataset.upload.close()
        except Exception:  # pragma: no cover
            pass

    if extension not in SUPPORTED_EXTENSIONS:
        return _fail(dataset, f"Unsupported dataset extension '{extension or filename}'.")

    try:
        if extension == ".zip":
            pairs = _extract_from_zip(
                raw, text_column=text_column, label_column=label_column, default_label=default_label
            )
        else:
            text = raw.decode("utf-8", "ignore")
            if extension == ".csv":
                pairs = list(_parse_csv(text, text_column=text_column, label_column=label_column, default_label=default_label))
            elif extension == ".json":
                pairs = list(_parse_json(text, text_column=text_column, label_column=label_column, default_label=default_label))
            elif extension in {".jsonl", ".ndjson"}:
                pairs = list(_parse_jsonl(text, text_column=text_column, label_column=label_column, default_label=default_label))
            else:
                pairs = list(_parse_txt(text, default_label=default_label))
    except DatasetImportError as exc:
        return _fail(dataset, str(exc))

    if not pairs:
        return _fail(dataset, "No records could be read from the dataset file.")

    if len(pairs) > MAX_RECORDS:
        pairs = pairs[:MAX_RECORDS]
        dataset.error_log = f"Dataset truncated to the first {MAX_RECORDS} records."

    return ingest_pairs(dataset, pairs)


def ingest_pairs(dataset: Dataset, pairs) -> Dataset:
    """Validate and store ``(content, raw_label)`` pairs as dataset records.

    This is the shared, strict ingestion path used by both file import and
    programmatic seeding. A record whose label cannot be mapped or whose content
    is invalid is stored as invalid — never silently coerced.
    """
    # Replace any previous import for idempotency.
    DatasetRecord.objects.filter(dataset=dataset).delete()

    seen_hashes: set[str] = set()
    distribution: dict[str, int] = {label.value: 0 for label in DatasetLabel}
    valid = invalid = duplicates = 0
    findings: dict[str, int] = {}
    label_mapping: dict[str, str] = {}
    records: list[DatasetRecord] = []

    for content, raw_label in pairs:
        raw_text = (content or "").strip()
        internal = resolve_label(raw_label)
        if raw_label is not None and str(raw_label).strip():
            label_mapping.setdefault(str(raw_label).strip(), internal.value if internal else "__UNMAPPED__")

        error = ""
        if internal is None:
            error = "label could not be mapped to the internal schema"
        else:
            error = _validate_content(dataset.modality, raw_text)

        content_hash = hashlib.sha256(raw_text.encode("utf-8", "ignore")).hexdigest() if raw_text else ""
        duplicate = bool(content_hash and content_hash in seen_hashes)

        is_valid = not error
        if error:
            invalid += 1
            findings[error.split(":")[0]] = findings.get(error.split(":")[0], 0) + 1
        else:
            valid += 1
            if duplicate:
                duplicates += 1
            else:
                distribution[internal.value] = distribution.get(internal.value, 0) + 1
        if content_hash:
            seen_hashes.add(content_hash)

        records.append(
            DatasetRecord(
                dataset=dataset,
                content=raw_text[:MAX_CONTENT_LENGTH],
                label=internal.value if internal else DatasetLabel.NEEDS_REVIEW,
                original_label=str(raw_label or "")[:64],
                content_hash=content_hash,
                is_duplicate=duplicate,
                is_valid=is_valid,
                validation_error=error[:200],
            )
        )

    DatasetRecord.objects.bulk_create(records, batch_size=1000)

    dataset.label_mapping = label_mapping
    dataset.stats = {
        "total_records": len(records),
        "valid_records": valid,
        "invalid_records": invalid,
        "duplicate_records": duplicates,
        "class_distribution": distribution,
        "trainable_records": valid - duplicates,
    }
    dataset.validation_report = {
        "findings": findings,
        "unmapped_labels": [k for k, v in label_mapping.items() if v == "__UNMAPPED__"],
    }
    dataset.status = DatasetStatus.READY if (valid - duplicates) > 0 else DatasetStatus.ERROR
    if dataset.status == DatasetStatus.ERROR and not dataset.error_log:
        dataset.error_log = "No valid, non-duplicate records were found."
    dataset.save()
    logger.info("Ingested dataset %s: %s valid / %s invalid", dataset.pk, valid, invalid)
    return dataset


def _fail(dataset: Dataset, message: str) -> Dataset:
    dataset.status = DatasetStatus.ERROR
    dataset.error_log = message
    dataset.save(update_fields=["status", "error_log", "updated_at"])
    logger.warning("Dataset import failed for %s: %s", dataset.pk, message)
    return dataset
