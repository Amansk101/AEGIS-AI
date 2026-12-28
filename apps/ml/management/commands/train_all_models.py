"""Train every implemented modality that has a READY dataset."""

from django.core.management.base import BaseCommand

from apps.ml import registry, services
from apps.ml.constants import (
    DEFAULT_MODEL_TYPE,
    IMPLEMENTED_MODALITIES,
    DatasetLabel,
    DatasetStatus,
    ModelStatus,
    Modality,
    THREAT_LABELS,
)
from apps.ml.models import Dataset, MLModel
from apps.ml.training import TrainingError

from ._common import parse_params


def _dataset_rank(dataset):
    distribution = (dataset.stats or {}).get("class_distribution", {})
    benign = int(distribution.get(DatasetLabel.BENIGN, 0) or 0)
    threat = sum(int(distribution.get(label, 0) or 0) for label in THREAT_LABELS)
    return (
        min(benign, threat),
        int((dataset.stats or {}).get("trainable_records", 0) or 0),
        dataset.created_at,
    )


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

        # Render's build filesystem is fresh on each deploy. Retire any registry
        # entry whose artifact will not be present in this release.
        for active in MLModel.objects.filter(status=ModelStatus.ACTIVE).select_related("dataset"):
            if (
                (active.dataset_id and active.dataset.is_demo)
                or not registry.artifact_available(active)
            ):
                active.status = ModelStatus.RETIRED
                active.save(update_fields=["status"])
                self.stdout.write(
                    self.style.WARNING(
                        f"[retire] {active.modality}: old model artifact is unavailable "
                        "or came from a demo dataset."
                    )
                )

        for modality in Modality.values:
            if modality not in IMPLEMENTED_MODALITIES:
                continue
            eligible_datasets = list(
                Dataset.objects.filter(
                    modality=modality,
                    status=DatasetStatus.READY,
                    is_demo=False,
                    is_archived=False,
                )
            )
            dataset = max(eligible_datasets, key=_dataset_rank, default=None)
            if dataset is None:
                self.stdout.write(
                    self.style.WARNING(
                        f"[skip] {modality}: no READY, non-demo production dataset. "
                        "Upload licensed, labelled data to train this modality."
                    )
                )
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
