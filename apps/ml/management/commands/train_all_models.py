"""Train every implemented modality that has a READY dataset."""

from django.core.management.base import BaseCommand

from apps.ml import services
from apps.ml.constants import DEFAULT_MODEL_TYPE, IMPLEMENTED_MODALITIES, DatasetStatus, Modality
from apps.ml.models import Dataset
from apps.ml.training import TrainingError

from ._common import parse_params


class Command(BaseCommand):
    help = "Train a model for every modality that currently has a READY labelled dataset."

    def add_arguments(self, parser):
        parser.add_argument("--test-size", type=float, default=0.2)
        parser.add_argument("--seed", type=int, default=42)
        parser.add_argument("--activate", action="store_true")
        parser.add_argument("--param", action="append", default=[], metavar="KEY=VALUE")

    def handle(self, *args, **options):
        params = parse_params(options.get("param"))
        trained = 0
        skipped = 0

        for modality in Modality.values:
            if modality not in IMPLEMENTED_MODALITIES:
                continue
            dataset = (
                Dataset.objects.filter(modality=modality, status=DatasetStatus.READY)
                .order_by("-created_at")
                .first()
            )
            if dataset is None:
                self.stdout.write(self.style.WARNING(f"[skip] {modality}: no READY dataset."))
                skipped += 1
                continue

            model_type = DEFAULT_MODEL_TYPE.get(modality, "")
            self.stdout.write(f"[run ] {modality}: '{dataset.name} {dataset.version}' as {model_type}")
            try:
                job = services.run_training(
                    dataset=dataset,
                    model_type=model_type,
                    hyperparameters=params,
                    test_size=float(options.get("test_size", 0.2)),
                    seed=int(options.get("seed", 42)),
                    auto_activate=bool(options.get("activate")),
                )
            except TrainingError as exc:
                self.stdout.write(self.style.ERROR(f"[fail] {modality}: {exc}"))
                skipped += 1
                continue

            if job.status == "COMPLETED":
                model = job.model
                self.stdout.write(
                    self.style.SUCCESS(
                        f"[done] {modality}: {model.name} {model.version} "
                        f"f1={model.metrics.get('f1')} status={model.status}"
                    )
                )
                trained += 1
            else:
                self.stdout.write(self.style.ERROR(f"[fail] {modality}: {job.error}"))
                skipped += 1

        self.stdout.write(f"\n{trained} model(s) trained, {skipped} skipped.")
