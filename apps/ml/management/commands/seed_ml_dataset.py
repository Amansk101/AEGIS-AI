"""Seed small, real, curated ML datasets for smoke-testing the training pipeline.

Two hand-authored sources are combined:

* the project's own curated starter corpus
  (:data:`apps.intelligence.services.STARTER_DATASET`); and
* a small supplemental corpus defined here.

Every sample is hand-authored and labelled by the AEGIS AI authors with recorded
provenance — nothing is synthesised filler and no metric is fabricated. URL
samples use reserved documentation IP ranges (RFC 5737) and clearly fictional
domains; UPI samples use non-existent handles. The command exists so an operator
can run a genuine end-to-end training demo without uploading anything.
**Production models should be trained on real, licensed datasets.**
"""

from django.core.management.base import BaseCommand

from apps.ml.constants import DatasetStatus, Modality
from apps.ml.datasets import ingest_pairs
from apps.ml.models import Dataset

SOURCE_NOTE = (
    "apps.intelligence.services.STARTER_DATASET + hand-authored supplemental demo corpus"
)

MODALITY_INPUT_TYPES = {
    Modality.TEXT: {"MESSAGE", "VOICE"},
    Modality.URL: {"URL"},
    Modality.UPI: {"UPI"},
    Modality.IMAGE: {"SCREENSHOT"},
    Modality.QR: {"QR"},
    Modality.VOICE: {"VOICE"},
    Modality.FILE: set(),
    Modality.MULTIMODAL: set(),
}

# Extra hand-authored samples so every implemented modality has enough labelled
# records (>= 2 per class) to train. Labels use the internal schema directly.
SUPPLEMENTAL_CORPUS: dict[str, list[tuple[str, str]]] = {
    Modality.TEXT: [
        (
            "Reminder: your electricity bill for this month has been generated. "
            "Pay through the official state board app or website at your convenience.",
            "BENIGN",
        ),
        (
            "Your Swiggy order has been delivered. Thanks for ordering with us — "
            "rate your experience in the app.",
            "BENIGN",
        ),
        (
            "Dear user, your account will be suspended in 30 minutes. Complete your KYC "
            "immediately at http://kyc-update-sbi-gov.in/pan-verify or lose access.",
            "SCAM",
        ),
        (
            "You have received a cashback of Rs 5000 from Jio. Click the link and enter your "
            "UPI PIN to claim it now: http://bit.ly/claim-prize-now",
            "SCAM",
        ),
    ],
    Modality.URL: [
        ("https://www.icicibank.com/personal-banking", "BENIGN"),
        ("https://www.irctc.co.in/nget/train-search", "BENIGN"),
        ("https://www.amazon.in/orders", "BENIGN"),
        ("https://www.flipkart.com/account/orders", "BENIGN"),
        ("https://www.incometax.gov.in/iec/foportal/", "BENIGN"),
        ("https://www.hdfcbank.com/personal/pay/cards", "BENIGN"),
        ("http://secure-hdfc-alerts.top/verify.php", "SCAM"),
        ("http://paytm-kyc-update.info/login?redirect=wallet", "SCAM"),
        ("http://bit.ly/claim-prize-now", "SCAM"),
        ("http://icici-verify-account.xyz/otp", "SCAM"),
        ("http://198.51.100.23/sbi/login/verify", "SCAM"),
        ("http://kyc-update-sbi-gov.in/pan-verify", "SCAM"),
    ],
    Modality.UPI: [
        ("priya.mehta@okhdfcbank || Splitting the rent for this month, please approve.", "BENIGN"),
        ("ravi.kumar@ybl || Sent the amount for the cab ride, thanks!", "BENIGN"),
        ("neha.gupta@paytm || Paying you back for lunch yesterday.", "BENIGN"),
        ("family.transfers@oksbi || Monthly grocery share from dad.", "BENIGN"),
        (
            "kyc-update@paytm || Your KYC is expiring, approve this collect request and enter "
            "your UPI PIN to keep your wallet active.",
            "SCAM",
        ),
        (
            "refund-support@ybl || To receive your refund, approve the request and enter your "
            "PIN immediately.",
            "SCAM",
        ),
        (
            "pm-care-helpdesk@okicici || Government relief amount pending — share your UPI PIN "
            "to release the funds urgently.",
            "SCAM",
        ),
        (
            "upi.reversal.cell@ybl || Your failed transaction will be reversed only after you "
            "authorise this collect request.",
            "SCAM",
        ),
    ],
    Modality.VOICE: [
        ("Hi, this is the clinic reception confirming your appointment tomorrow at 10 AM.", "BENIGN"),
        ("Good morning, this is your delivery partner. I am at the gate with your parcel.", "BENIGN"),
        ("Hello, this is the electricity board. Your payment is up to date, no action is needed.", "BENIGN"),
        ("Hi, just checking in about the weekend trip. Let me know what time works for you.", "BENIGN"),
        (
            "I am calling from the Income Tax Department. A case is registered against your PAN. "
            "Transfer the settlement amount immediately or police will arrest you. Do not tell anyone.",
            "SCAM",
        ),
        (
            "Sir, your bank account will be blocked today itself. Install this support app and share "
            "the OTP to keep it active.",
            "SCAM",
        ),
        (
            "This is the cyber crime branch. A parcel with narcotics was found in your name. Stay on "
            "video call, do not disconnect, or a digital arrest warrant will be issued.",
            "SCAM",
        ),
        (
            "Congratulations, you have won a mega lottery. Transfer the processing fee right now via "
            "UPI to claim the prize.",
            "SCAM",
        ),
    ],
    Modality.IMAGE: [
        (
            "HDFC Bank\nPayment of Rs 1,200.00 to BigBasket was successful.\nRef No 4021987\n"
            "Available Balance Rs 23,450.12",
            "BENIGN",
        ),
        (
            "SBI\nYour A/c XX1234 has been credited with Rs 5,000.00 by NEFT on 02-05-2026. "
            "Balance: Rs 8,900.00",
            "BENIGN",
        ),
        ("PhonePe\nPaid Rs 250 to Sharma Kirana. Transaction ID TXN99213.", "BENIGN"),
        ("IRCTC\nYour ticket PNR 4521890 is confirmed. Happy journey.", "BENIGN"),
        (
            "SBI KYC Alert: Your account will be blocked in 24 hours. Update KYC now at "
            "http://sbi-kyc-verify.tk and enter OTP to keep account active.",
            "SCAM",
        ),
        (
            "Payment Successful Rs 49,999 received. To claim your refund of Rs 5,000 click "
            "https://tinyurl.com/claim-refund and enter your UPI PIN.",
            "SCAM",
        ),
        (
            "Congratulations! You won Rs 25,000 lucky draw. Scan this QR and pay Rs 999 processing "
            "fee to receive prize.",
            "SCAM",
        ),
        (
            "Dear user, your debit card is suspended. Verify immediately by sharing CVV and OTP with "
            "our customer care.",
            "SCAM",
        ),
    ],
    Modality.QR: [
        ("upi://pay?pa=sharma.kirana@ybl&pn=Sharma%20Kirana&am=250.00&cu=INR", "BENIGN"),
        ("https://www.swiggy.com/restaurants", "BENIGN"),
        ("https://www.irctc.co.in/nget/train-search", "BENIGN"),
        ("WIFI:S:HomeNetwork;T:WPA;P:guestwifi123;;", "BENIGN"),
        (
            "upi://pay?pa=refund-support@ybl&pn=Refund&am=5000.00&cu=INR&tn=Claim%20your%20refund%20now",
            "SCAM",
        ),
        ("http://secure-hdfc-alerts.top/verify.php?redirect=wallet", "SCAM"),
        ("http://paytm-kyc-update.info/login", "SCAM"),
        (
            "upi://pay?pa=pm-care-helpdesk@okicici&pn=Govt%20Relief&tn=Enter%20UPI%20PIN%20to%20"
            "release%20funds",
            "SCAM",
        ),
    ],
    Modality.FILE: [
        ('{"filename": "invoice_2026.pdf", "mime": "application/pdf", "size": 84213}', "BENIGN"),
        (
            '{"filename": "report_final.docx", "mime": '
            '"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "size": 23011}',
            "BENIGN",
        ),
        ('{"filename": "holiday_photo.jpg", "mime": "image/jpeg", "size": 1540220}', "BENIGN"),
        ('{"filename": "budget.xlsx", "mime": "application/vnd.ms-excel", "size": 51200}', "BENIGN"),
        ('{"filename": "salary_slip.pdf.exe", "mime": "application/pdf", "size": 655360}', "MALICIOUS"),
        ('{"filename": "invoice.pdf.scr", "mime": "application/pdf", "size": 220200}', "MALICIOUS"),
        (
            '{"filename": "statement.xlsm", "mime": '
            '"application/vnd.ms-excel.sheet.macroEnabled.12", "size": 98304}',
            "MALICIOUS",
        ),
        ('{"filename": "setup_photo.jpg.exe", "mime": "image/jpeg", "size": 1048576}', "MALICIOUS"),
    ],
    Modality.MULTIMODAL: [
        ('{"url_score": 0.05, "text_score": 0.1}', "BENIGN"),
        ('{"url_score": 0.0, "text_score": 0.0, "qr_score": 0.0}', "BENIGN"),
        ('{"text_score": 0.15, "image_score": 0.2}', "BENIGN"),
        ('{"upi_score": 0.1, "text_score": 0.0, "url_score": 0.0}', "BENIGN"),
        ('{"url_score": 0.92, "text_score": 0.88}', "SCAM"),
        ('{"upi_score": 0.95, "text_score": 0.9, "qr_score": 0.9}', "SCAM"),
        ('{"text_score": 0.97, "voice_score": 0.9}', "SCAM"),
        (
            '{"url_score": 0.8, "qr_score": 0.85, "text_score": 0.95, "image_score": 0.9}',
            "SCAM",
        ),
    ],
}


class Command(BaseCommand):
    help = "Create small curated ML datasets (all modalities) for pipeline verification."

    def add_arguments(self, parser):
        parser.add_argument("--force", action="store_true", help="Re-import even if a READY dataset exists.")

    def handle(self, *args, **options):
        from apps.intelligence.services import STARTER_DATASET

        created = 0
        for modality, input_types in MODALITY_INPUT_TYPES.items():
            name = f"AEGIS curated starter ({modality})"
            version = "v1"

            existing = Dataset.objects.filter(name=name, version=version).first()
            if existing and not existing.is_demo:
                existing.is_demo = True
                existing.save(update_fields=["is_demo", "updated_at"])
            if existing and existing.status == DatasetStatus.READY and not options.get("force"):
                self.stdout.write(f"[skip] {modality}: '{name} {version}' already imported.")
                continue

            dataset = existing or Dataset(
                name=name,
                version=version,
                modality=modality,
                description="Small hand-labelled corpus for pipeline verification.",
                source=SOURCE_NOTE,
                license="Project-internal curated sample data.",
                labeling_method="Manual labelling by the AEGIS AI authors.",
                intended_use="Smoke-testing and demonstration of the ML training pipeline.",
                known_limitations=(
                    "Very small and not representative. Do not use for production accuracy claims."
                ),
                is_demo=True,
            )
            dataset.is_demo = True
            dataset.status = DatasetStatus.DRAFT
            dataset.save()

            pairs = [
                (item["safe_text"], item["label"])
                for item in STARTER_DATASET
                if item.get("input_type") in input_types
            ]
            pairs.extend(SUPPLEMENTAL_CORPUS.get(modality, []))

            # De-duplicate by content while preserving order.
            seen: set[str] = set()
            unique_pairs = []
            for content, label in pairs:
                key = (content or "").strip()
                if key and key in seen:
                    continue
                seen.add(key)
                unique_pairs.append((content, label))

            ingest_pairs(dataset, unique_pairs)

            stats = dataset.stats or {}
            self.stdout.write(
                self.style.SUCCESS(
                    f"[done] {modality}: {stats.get('trainable_records', 0)} trainable records "
                    f"(valid {stats.get('valid_records', 0)}, invalid {stats.get('invalid_records', 0)})."
                )
            )
            created += 1

        self.stdout.write(
            f"\n{created} dataset(s) prepared. Train with e.g. `python manage.py train_text_model "
            "--dataset-id <id>`."
        )
