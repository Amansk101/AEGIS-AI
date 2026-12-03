"""Management command to evaluate deterministic detectors against verified DatasetSamples."""

from django.core.management.base import BaseCommand

from apps.intelligence.services import run_detector_evaluation


class Command(BaseCommand):
    help = "Run the repeatable offline detector evaluation pipeline on verified DatasetSamples."

    def handle(self, *args, **options):
        run = run_detector_evaluation()
        self.stdout.write(
            self.style.SUCCESS(
                f"Evaluated {run.total_samples} verified sample(s) "
                f"(positives={run.scam_positive_count}): "
                f"Precision={run.precision:.4f}, Recall={run.recall:.4f}, "
                f"F1={run.f1_score:.4f}, FPR={run.false_positive_rate:.4f}, "
                f"FNR={run.false_negative_rate:.4f}"
            )
        )
