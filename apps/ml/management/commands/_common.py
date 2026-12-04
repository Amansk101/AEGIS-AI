"""Shared argument parsing and dataset resolution for training commands."""

from __future__ import annotations

import os

from django.core.management.base import BaseCommand, CommandError

from apps.ml import services
from apps.ml.constants import (
    DEFAULT_MODEL_TYPE,
    IMPLEMENTED_MODALITIES,
    MODEL_TYPES_BY_MODALITY,
    DatasetStatus,
)
from apps.ml.datasets import import_dataset
from apps.ml.models import Dataset, TrainingJob
from apps.ml.training import TrainingError


def add_training_arguments(parser) -> None:
    parser.add_argument("--dataset-id", type=int, help="Primary key of an existing ML Dataset.")
    parser.add_argument("--dataset", help="Dataset name (the newest READY version is used).")
    parser.add_argument("--dataset-file", help="Import a dataset from this local file path first.")
    parser.add_argument("--name", default="", help="Dataset name when using --dataset-file.")
    parser.add_argument("--dataset-version", default="v1", help="Dataset version when using --dataset-file.")
    parser.add_argument("--text-column", default="", help="Column holding the content.")
    parser.add_argument("--label-column", default="", help="Column holding the label.")
    parser.add_argument("--default-label", default="", help="Label to assume when none is present.")
    parser.add_argument("--model-type", default="", help="Model type (defaults per modality).")
    parser.add_argument("--model-name", default="", help="Name for the trained model.")
    parser.add_argument("--model-version", default="", help="Version for the trained model.")
    parser.add_argument("--test-size", type=float, default=0.2, help="Held-out fraction (0-0.5).")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    parser.add_argument(
        "--param",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Hyperparameter override, repeatable (e.g. --param C=2.0).",
    )
    parser.add_argument("--activate", action="store_true", help="Activate the model if it passes thresholds.")


def parse_params(pairs) -> dict:
    params: dict = {}
    for item in pairs or []:
        if "=" not in item:
            raise CommandError(f"--param expects KEY=VALUE, received '{item}'.")
        key, _, raw = item.partition("=")
        value: object = raw
        try:
            value = int(raw)
        except ValueError:
            try:
                value = float(raw)
            except ValueError:
                value = raw
        params[key.strip()] = value
    return params


def resolve_dataset(options) -> Dataset:
    dataset_id = options.get("dataset_id")
    dataset_name = options.get("dataset")
    dataset_file = options.get("dataset_file")

    supplied = [bool(dataset_id), bool(dataset_name), bool(dataset_file)]
    if sum(supplied) != 1:
        raise CommandError("Provide exactly one of --dataset-id, --dataset or --dataset-file.")

    if dataset_file:
        if not os.path.exists(dataset_file):
            raise CommandError(f"Dataset file not found: {dataset_file}")
        name = options.get("name") or os.path.splitext(os.path.basename(dataset_file))[0]
        modality = options["modality"]
        dataset = Dataset.objects.create(
            name=name[:160],
            version=(options.get("dataset_version") or "v1")[:40],
            modality=modality,
            original_filename=os.path.basename(dataset_file),
            status=DatasetStatus.DRAFT,
        )
        with open(dataset_file, "rb") as handle:
            from django.core.files.base import File

            dataset.upload.save(os.path.basename(dataset_file), File(handle), save=True)
        dataset.size_bytes = dataset.upload.size
        dataset.save(update_fields=["size_bytes"])
        dataset = import_dataset(
            dataset,
            text_column=options.get("text_column", ""),
            label_column=options.get("label_column", ""),
            default_label=options.get("default_label", ""),
        )
        if dataset.status != DatasetStatus.READY:
            raise CommandError(
                f"Dataset import failed: {dataset.error_log or 'no valid records were found.'}"
            )
        return dataset

    if dataset_id:
        dataset = Dataset.objects.filter(pk=dataset_id).first()
        if dataset is None:
            raise CommandError(f"No ML dataset with id {dataset_id}.")
        return dataset

    dataset = (
        Dataset.objects.filter(name=dataset_name, status=DatasetStatus.READY)
        .order_by("-created_at")
        .first()
    )
    if dataset is None:
        raise CommandError(f"No READY dataset named '{dataset_name}'.")
    return dataset


class TrainingCommand(BaseCommand):
    """Base class for the per-modality training commands."""

    modality = ""

    def add_arguments(self, parser):
        add_training_arguments(parser)

    def handle(self, *args, **options):
        options["modality"] = self.modality
        modality = self.modality

        if modality not in IMPLEMENTED_MODALITIES:
            raise CommandError(
                f"The {modality} training pipeline is not implemented yet. Only "
                f"{', '.join(sorted(IMPLEMENTED_MODALITIES))} currently have a real training "
                "pipeline. No model was trained."
            )

        model_type = options.get("model_type") or DEFAULT_MODEL_TYPE.get(modality, "")
        allowed = MODEL_TYPES_BY_MODALITY.get(modality, set())
        if model_type not in allowed:
            raise CommandError(
                f"Model type '{model_type}' is not valid for {modality}. Choose from: "
                f"{', '.join(sorted(allowed))}."
            )

        test_size = float(options.get("test_size", 0.2))
        if not 0.05 <= test_size <= 0.5:
            raise CommandError("--test-size must be between 0.05 and 0.5.")

        dataset = resolve_dataset(options)
        if dataset.modality != modality:
            raise CommandError(
                f"Dataset '{dataset.name}' has modality {dataset.modality}, not {modality}."
            )

        params = parse_params(options.get("param"))

        self.stdout.write(
            f"Training {modality} / {model_type} on '{dataset.name} {dataset.version}' "
            f"({dataset.valid_count} usable records)…"
        )

        try:
            job = services.run_training(
                dataset=dataset,
                model_type=model_type,
                hyperparameters=params,
                test_size=test_size,
                seed=int(options.get("seed", 42)),
                model_name=options.get("model_name", ""),
                version=options.get("model_version", ""),
                auto_activate=bool(options.get("activate")),
            )
        except TrainingError as exc:
            raise CommandError(str(exc)) from exc

        self._report(job)

    def _report(self, job: TrainingJob) -> None:
        if job.status != "COMPLETED":
            raise CommandError(f"Training failed: {job.error or 'unknown error'}")
        model = job.model
        metrics = model.metrics or {}
        self.stdout.write(self.style.SUCCESS(f"Trained model: {model.name} {model.version}"))
        self.stdout.write(f"  artifact     : {model.artifact_path} ({model.artifact_size} bytes)")
        self.stdout.write(f"  sha256       : {model.artifact_sha256}")
        self.stdout.write(f"  train / test : {model.training_rows} / {model.test_rows}")
        for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"):
            if metrics.get(key) is not None:
                self.stdout.write(f"  {key:<13}: {metrics[key]}")
        if model.status == "ACTIVE":
            self.stdout.write(self.style.SUCCESS("  status       : ACTIVE"))
        else:
            self.stdout.write("  status       : CANDIDATE (not deployed)")
