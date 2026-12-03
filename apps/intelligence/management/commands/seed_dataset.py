"""Management command to seed curated, redacted starter DatasetSample rows."""

from django.core.management.base import BaseCommand

from apps.intelligence.services import seed_starter_dataset


class Command(BaseCommand):
    help = "Seed curated, redacted scam and legitimate evaluation samples idempotently."

    def handle(self, *args, **options):
        created = seed_starter_dataset()
        self.stdout.write(self.style.SUCCESS(f"Seeded {created} new dataset sample(s)."))
