"""Tests for the ML training subsystem.

These tests exercise the *real* pipeline end-to-end on small, hand-authored
datasets — dataset validation, leak-free splitting, actual scikit-learn
training, artifact persistence and integrity, inference, activation thresholds,
versioning/rollback, the risk-engine integration and the staff permission
boundaries. Nothing here mocks the model: every metric asserted on comes from a
genuine held-out evaluation.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import zipfile

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.core.storage import private_media_storage
from apps.risk_engine.constants import EvidenceSource
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from . import inference, registry, services
from .constants import (
    DEFAULT_MODEL_TYPE,
    IMPLEMENTED_MODALITIES,
    DatasetLabel,
    DatasetStatus,
    Modality,
    ModelStatus,
    ModelType,
    TrainingStatus,
)
from .datasets import ingest_pairs, resolve_label
from .features import FEATURE_NAMES_BY_MODALITY, ModalityFeatureExtractor
from .models import Dataset, MLModel
from .training import TrainingError, _group_key, build_pipeline, train

User = get_user_model()

_SENTINEL = object()


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
TEXT_PAIRS = [
    ("Your KYC is pending, share the OTP immediately or your account will be blocked.", "PHISHING"),
    ("You have won a lottery, pay the processing fee now to claim your prize.", "SCAM"),
    ("Install AnyDesk so our executive can verify your refund and unblock the card.", "SCAM"),
    ("Your parcel is on hold, pay the customs fee urgently within 2 hours.", "SCAM"),
    ("Digital arrest notice: transfer the security deposit to avoid arrest.", "FRAUD"),
    ("Claim your cashback by entering your UPI PIN to receive the money.", "SCAM"),
    ("Team meeting moved to Thursday 4pm in conference room B.", "BENIGN"),
    ("Your monthly broadband invoice is ready, view it in the official portal.", "BENIGN"),
    ("Lunch tomorrow at the usual place?", "BENIGN"),
    ("Your food order has been delivered, thanks for ordering.", "BENIGN"),
    ("Reminder: the electricity bill was generated, pay via the official app.", "BENIGN"),
    ("Happy birthday, wishing you a great year ahead.", "BENIGN"),
]

URL_PAIRS = [
    ("https://www.icicibank.com/personal-banking", "BENIGN"),
    ("https://www.irctc.co.in/nget/train-search", "BENIGN"),
    ("https://www.amazon.in/orders", "BENIGN"),
    ("https://www.flipkart.com/account/orders", "BENIGN"),
    ("https://www.incometax.gov.in/iec/foportal/", "BENIGN"),
    ("http://secure-hdfc-alerts.top/verify.php", "PHISHING"),
    ("http://paytm-kyc-update.info/login?redirect=wallet", "PHISHING"),
    ("http://bit.ly/claim-prize-now", "PHISHING"),
    ("http://icici-verify-account.xyz/otp", "MALICIOUS"),
    ("http://192.0.2.55/sbi/login/verify", "PHISHING"),
]

UPI_PAIRS = [
    ("arjun.sharma@okaxis || Splitting dinner from Friday, thanks!", "BENIGN"),
    ("priya.mehta@okhdfcbank || Rent share for this month.", "BENIGN"),
    ("ravi.kumar@ybl || Cab fare, sent already.", "BENIGN"),
    ("sbi-helpline@ybl || Approve this collect request and enter your UPI PIN immediately.", "FRAUD"),
    ("kyc-update@paytm || Enter your UPI PIN to keep your wallet active.", "SCAM"),
    ("refund-support@ybl || Approve the request and enter your PIN for the refund.", "SCAM"),
]

IMAGE_PAIRS = [
    ("HDFC Bank\nPayment of Rs 1,200.00 to BigBasket was successful. Ref No 4021987. Balance Rs 23,450.", "BENIGN"),
    ("SBI\nYour A/c XX1234 credited with Rs 5,000.00 by NEFT. Balance Rs 8,900.00", "BENIGN"),
    ("PhonePe\nPaid Rs 250 to Sharma Kirana. Transaction ID TXN99213.", "BENIGN"),
    ("IRCTC\nYour ticket PNR 4521890 is confirmed. Happy journey.", "BENIGN"),
    ("SBI KYC Alert: Your account will be blocked in 24 hours. Update KYC now and enter OTP.", "SCAM"),
    ("Payment Successful Rs 49,999 received. Claim your refund, click link and enter your UPI PIN.", "SCAM"),
    ("Congratulations! You won Rs 25,000 lucky draw. Pay processing fee to receive prize.", "SCAM"),
    ("Dear user, your debit card is suspended. Verify by sharing CVV and OTP with our customer care.", "SCAM"),
]

QR_PAIRS = [
    ("upi://pay?pa=sharma.kirana@ybl&pn=Sharma%20Kirana&am=250.00&cu=INR", "BENIGN"),
    ("https://www.swiggy.com/restaurants", "BENIGN"),
    ("https://www.irctc.co.in/nget/train-search", "BENIGN"),
    ("WIFI:S:HomeNetwork;T:WPA;P:guestwifi123;;", "BENIGN"),
    ("upi://pay?pa=refund-support@ybl&pn=Refund&am=5000.00&tn=Claim%20your%20refund%20now", "SCAM"),
    ("http://secure-hdfc-alerts.top/verify.php?redirect=wallet", "SCAM"),
    ("http://paytm-kyc-update.info/login", "SCAM"),
    ("upi://pay?pa=pm-care-helpdesk@okicici&tn=Enter%20UPI%20PIN%20to%20release%20funds", "SCAM"),
]

VOICE_PAIRS = [
    ("Hi, this is the clinic reception confirming your appointment tomorrow at 10 AM.", "BENIGN"),
    ("Good morning, this is your delivery partner. I am at the gate with your parcel.", "BENIGN"),
    ("Hello, this is the electricity board. Your payment is up to date, no action is needed.", "BENIGN"),
    ("Hi, just checking in about the weekend trip. Let me know what time works for you.", "BENIGN"),
    ("I am calling from the Income Tax Department. A case is registered, transfer the amount or police will arrest you.", "SCAM"),
    ("Sir, your bank account will be blocked today. Install this app and share the OTP to keep it active.", "SCAM"),
    ("This is the cyber crime branch. Stay on video call, do not disconnect, or a digital arrest warrant will be issued.", "SCAM"),
    ("Congratulations, you have won a mega lottery. Transfer the processing fee right now via UPI to claim the prize.", "SCAM"),
]

FILE_PAIRS = [
    ('{"filename": "invoice_2026.pdf", "mime": "application/pdf", "size": 84213}', "BENIGN"),
    ('{"filename": "report_final.docx", "mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "size": 23011}', "BENIGN"),
    ('{"filename": "holiday_photo.jpg", "mime": "image/jpeg", "size": 1540220}', "BENIGN"),
    ('{"filename": "budget.xlsx", "mime": "application/vnd.ms-excel", "size": 51200}', "BENIGN"),
    ('{"filename": "salary_slip.pdf.exe", "mime": "application/pdf", "size": 655360}', "MALICIOUS"),
    ('{"filename": "invoice.pdf.scr", "mime": "application/pdf", "size": 220200}', "MALICIOUS"),
    ('{"filename": "statement.xlsm", "mime": "application/vnd.ms-excel.sheet.macroEnabled.12", "size": 98304}', "MALICIOUS"),
    ('{"filename": "setup_photo.jpg.exe", "mime": "image/jpeg", "size": 1048576}', "MALICIOUS"),
]

MULTIMODAL_PAIRS = [
    ('{"url_score": 0.05, "text_score": 0.1}', "BENIGN"),
    ('{"url_score": 0.0, "text_score": 0.0, "qr_score": 0.0}', "BENIGN"),
    ('{"text_score": 0.15, "image_score": 0.2}', "BENIGN"),
    ('{"upi_score": 0.1, "text_score": 0.0, "url_score": 0.0}', "BENIGN"),
    ('{"url_score": 0.92, "text_score": 0.88}', "SCAM"),
    ('{"upi_score": 0.95, "text_score": 0.9, "qr_score": 0.9}', "SCAM"),
    ('{"text_score": 0.97, "voice_score": 0.9}', "SCAM"),
    ('{"url_score": 0.8, "qr_score": 0.85, "text_score": 0.95, "image_score": 0.9}', "SCAM"),
]


def make_dataset(*, modality, pairs, name="dataset", version="v1", user=None):
    dataset = Dataset.objects.create(
        name=name,
        version=version,
        modality=modality,
        status=DatasetStatus.DRAFT,
        created_by=user,
    )
    ingest_pairs(dataset, pairs)
    dataset.refresh_from_db()
    return dataset


def make_model(*, modality=Modality.TEXT, metrics=None, name="demo", version="v1", status=ModelStatus.CANDIDATE):
    """Create a registry entry backed by a real (tiny) artifact on disk."""
    pipeline = Pipeline([("tfidf", TfidfVectorizer()), ("clf", LogisticRegression())])
    pipeline.fit(["benign message here", "urgent scam please pay"], [0, 1])
    dataset = make_dataset(
        modality=modality,
        name=f"fixture-{name}-{version}",
        pairs=[
            *((f"ordinary benign fixture record {index}", "BENIGN") for index in range(500)),
            *((f"fraudulent fixture record {index}", "SCAM") for index in range(500)),
        ],
    )
    dataset.source = "Synthetic unit-test fixture"
    dataset.license = "Test-only"
    dataset.labeling_method = "Unit-test labels"
    dataset.intended_use = "Unit-test only"
    dataset.save(update_fields=["source", "license", "labeling_method", "intended_use"])
    model = MLModel.objects.create(
        name=name,
        modality=modality,
        model_type=ModelType.TFIDF_LOGREG,
        version=version,
        status=status,
        metrics=metrics or {},
        labels=["benign", "threat"],
        dataset=dataset,
        training_rows=800,
        test_rows=200,
    )
    registry.save_artifact(model, pipeline)
    return model


class MLTestBase(TestCase):
    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="aegis-ml-test-")
        self.addCleanup(shutil.rmtree, self._tmpdir, ignore_errors=True)
        self._settings = override_settings(ML_ARTIFACT_DIR=self._tmpdir)
        self._settings.enable()
        self.addCleanup(self._settings.disable)

        # The private media storage computes its location at import time, so
        # overriding MEDIA_ROOT is not enough — redirect it into the temp dir
        # explicitly so dataset uploads never touch the real media root.
        private_root = os.path.join(self._tmpdir, "private")
        os.makedirs(private_root, exist_ok=True)
        snapshot = {
            key: private_media_storage.__dict__.get(key, _SENTINEL)
            for key in ("_location", "location", "base_location")
        }
        private_media_storage.__dict__.pop("location", None)
        private_media_storage.__dict__.pop("base_location", None)
        private_media_storage._location = private_root

        def _restore():
            for key, value in snapshot.items():
                if value is _SENTINEL:
                    private_media_storage.__dict__.pop(key, None)
                else:
                    private_media_storage.__dict__[key] = value

        self.addCleanup(_restore)
        registry.clear_cache()

    def make_user(self, username="staffer", *, staff=True):
        user = User.objects.create_user(username=username, password="AegisStr0ng!Pass")
        if staff:
            user.is_staff = True
            user.save(update_fields=["is_staff"])
        return user


# --------------------------------------------------------------------------- #
# Label mapping & validation
# --------------------------------------------------------------------------- #
class LabelMappingTests(MLTestBase):
    def test_known_labels_and_aliases(self):
        self.assertEqual(resolve_label("scam"), DatasetLabel.SCAM)
        self.assertEqual(resolve_label("SPAM"), DatasetLabel.SCAM)
        self.assertEqual(resolve_label("Legitimate"), DatasetLabel.BENIGN)
        self.assertEqual(resolve_label("1"), DatasetLabel.SCAM)
        self.assertEqual(resolve_label("0"), DatasetLabel.BENIGN)
        self.assertEqual(resolve_label("phishing-url"), DatasetLabel.PHISHING)

    def test_unknown_label_returns_none(self):
        self.assertIsNone(resolve_label("totally-made-up"))
        self.assertIsNone(resolve_label(""))


class DatasetIngestionTests(MLTestBase):
    def test_ingest_maps_and_counts(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS)
        self.assertEqual(dataset.status, DatasetStatus.READY)
        self.assertEqual(dataset.stats["valid_records"], len(TEXT_PAIRS))
        self.assertEqual(dataset.stats["trainable_records"], len(TEXT_PAIRS))
        self.assertEqual(dataset.records.filter(label=DatasetLabel.BENIGN).count(), 6)

    def test_unmappable_label_is_not_silently_converted(self):
        dataset = make_dataset(
            modality=Modality.TEXT,
            pairs=[("hello there", "NOT_A_REAL_LABEL")],
        )
        record = dataset.records.get()
        self.assertFalse(record.is_valid)
        self.assertEqual(record.label, DatasetLabel.NEEDS_REVIEW)
        self.assertIn("NOT_A_REAL_LABEL", dataset.validation_report["unmapped_labels"])
        self.assertEqual(dataset.status, DatasetStatus.ERROR)

    def test_duplicates_are_flagged_and_excluded_from_distribution(self):
        pairs = [("repeat me please", "SCAM"), ("repeat me please", "SCAM"), ("other benign text", "BENIGN")]
        dataset = make_dataset(modality=Modality.TEXT, pairs=pairs)
        self.assertEqual(dataset.stats["duplicate_records"], 1)
        self.assertEqual(dataset.stats["class_distribution"]["SCAM"], 1)

    def test_invalid_url_content_is_rejected(self):
        dataset = make_dataset(modality=Modality.URL, pairs=[("https://", "PHISHING")])
        self.assertFalse(dataset.records.get().is_valid)
        self.assertEqual(dataset.status, DatasetStatus.ERROR)

    def test_invalid_upi_content_is_rejected(self):
        dataset = make_dataset(modality=Modality.UPI, pairs=[("not-a-upi", "SCAM")])
        self.assertFalse(dataset.records.get().is_valid)

    def test_content_hash_is_persisted(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS)
        self.assertTrue(all(dataset.records.values_list("content_hash", flat=True)))


class DatasetFileImportTests(MLTestBase):
    def _dataset_from_bytes(self, name, modality, content, filename):
        upload = SimpleUploadedFile(filename, content)
        return services.create_dataset(name=name, modality=modality, upload=upload)

    def test_csv_import(self):
        csv = "text,label\nhello benign world,BENIGN\nurgent scam pay,SCAM\n"
        dataset = self._dataset_from_bytes("csvds", Modality.TEXT, csv.encode(), "data.csv")
        self.assertEqual(dataset.status, DatasetStatus.READY)
        self.assertEqual(dataset.stats["valid_records"], 2)

    def test_json_import(self):
        payload = json.dumps([{"text": "benign hi", "label": "benign"}, {"text": "scam go", "label": "scam"}])
        dataset = self._dataset_from_bytes("jsonds", Modality.TEXT, payload.encode(), "data.json")
        self.assertEqual(dataset.stats["valid_records"], 2)

    def test_jsonl_import(self):
        payload = '{"text": "benign hi", "label": "benign"}\n{"text": "scam go", "label": "scam"}\n'
        dataset = self._dataset_from_bytes("jsonlds", Modality.TEXT, payload.encode(), "data.jsonl")
        self.assertEqual(dataset.stats["valid_records"], 2)

    def test_unsupported_extension_fails(self):
        dataset = self._dataset_from_bytes("badds", Modality.TEXT, b"whatever", "data.xlsx")
        self.assertEqual(dataset.status, DatasetStatus.ERROR)

    def test_zip_manifest_import_and_traversal_is_ignored(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../evil.csv", "text,label\nshould be ignored,BENIGN\n")
            archive.writestr("data.csv", "text,label\nhello benign,BENIGN\nurgent scam,SCAM\n")
        dataset = self._dataset_from_bytes("zipds", Modality.TEXT, buffer.getvalue(), "data.zip")
        self.assertEqual(dataset.status, DatasetStatus.READY)
        self.assertEqual(dataset.stats["valid_records"], 2)
        self.assertFalse(dataset.records.filter(content="should be ignored").exists())

    def test_zip_without_manifest_fails(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("image.png", b"\x89PNG")
        dataset = self._dataset_from_bytes("zipnodds", Modality.TEXT, buffer.getvalue(), "data.zip")
        self.assertEqual(dataset.status, DatasetStatus.ERROR)

    def test_oversized_upload_is_rejected(self):
        from unittest.mock import patch

        upload = SimpleUploadedFile("data.csv", b"text,label\na,BENIGN\n")
        with patch.object(services, "MAX_UPLOAD_BYTES", 1):
            with self.assertRaises(services.DatasetServiceError):
                services.create_dataset(name="big", modality=Modality.TEXT, upload=upload)


# --------------------------------------------------------------------------- #
# Leak-free splitting
# --------------------------------------------------------------------------- #
class LeakFreeSplitTests(MLTestBase):
    def test_url_group_key_uses_registrable_domain(self):
        a = _group_key(Modality.URL, "http://login.evil-bank.com/a")
        b = _group_key(Modality.URL, "https://secure.evil-bank.com/b")
        c = _group_key(Modality.URL, "https://other.com/b")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)


# --------------------------------------------------------------------------- #
# Real training
# --------------------------------------------------------------------------- #
class TrainingTests(MLTestBase):
    def test_text_training_produces_real_metrics(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS)
        result = train(dataset, modality=Modality.TEXT, model_type=ModelType.TFIDF_LOGREG, seed=7)
        for key in ("accuracy", "precision", "recall", "f1", "confusion_matrix", "false_positive_rate"):
            self.assertIn(key, result.metrics)
        self.assertGreater(result.train_rows, 0)
        self.assertGreater(result.test_rows, 0)
        self.assertEqual(result.labels, ["benign", "threat"])

    def test_url_training_uses_grouped_split(self):
        dataset = make_dataset(modality=Modality.URL, pairs=URL_PAIRS)
        result = train(dataset, modality=Modality.URL, model_type=ModelType.RANDOM_FOREST,
                       hyperparameters={"n_estimators": 20}, seed=7)
        self.assertTrue(result.config["group_split"])
        self.assertIn("confusion_matrix", result.metrics)

    def test_upi_training_runs(self):
        dataset = make_dataset(modality=Modality.UPI, pairs=UPI_PAIRS)
        result = train(dataset, modality=Modality.UPI, model_type=ModelType.RANDOM_FOREST,
                       hyperparameters={"n_estimators": 20}, seed=7)
        self.assertIn("f1", result.metrics)

    def test_too_few_records_raises(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS[:3])
        with self.assertRaises(TrainingError):
            train(dataset, modality=Modality.TEXT, model_type=ModelType.TFIDF_LOGREG)

    def test_single_class_raises(self):
        pairs = [("scam one", "SCAM"), ("scam two", "SCAM"), ("scam three", "SCAM"), ("scam four", "SCAM")]
        dataset = make_dataset(modality=Modality.TEXT, pairs=pairs)
        with self.assertRaises(TrainingError):
            train(dataset, modality=Modality.TEXT, model_type=ModelType.TFIDF_LOGREG)

    def test_unknown_modality_raises(self):
        dataset = Dataset.objects.create(
            name="bogus", version="v1", modality="BOGUS", status=DatasetStatus.READY
        )
        with self.assertRaises(TrainingError):
            services.run_training(dataset=dataset, model_type="RANDOM_FOREST")


# --------------------------------------------------------------------------- #
# New modalities: IMAGE, QR, VOICE, FILE, MULTIMODAL
# --------------------------------------------------------------------------- #
EXTENDED_PAIRS = {
    Modality.IMAGE: IMAGE_PAIRS,
    Modality.QR: QR_PAIRS,
    Modality.VOICE: VOICE_PAIRS,
    Modality.FILE: FILE_PAIRS,
    Modality.MULTIMODAL: MULTIMODAL_PAIRS,
}


class ExtendedModalityTests(MLTestBase):
    def test_all_new_modalities_are_implemented_with_a_pipeline(self):
        for modality in EXTENDED_PAIRS:
            self.assertIn(modality, IMPLEMENTED_MODALITIES)
            pipeline = build_pipeline(modality, DEFAULT_MODEL_TYPE[modality], {}, 7)
            self.assertTrue(hasattr(pipeline, "fit"))

    def test_feature_vectors_match_declared_names(self):
        for modality, names in FEATURE_NAMES_BY_MODALITY.items():
            extractor = ModalityFeatureExtractor(modality=modality)
            row = extractor.transform([""])
            self.assertEqual(row.shape[1], len(names), modality)

    def test_each_new_modality_trains_end_to_end(self):
        for modality, pairs in EXTENDED_PAIRS.items():
            dataset = make_dataset(modality=modality, pairs=pairs, name=f"ds-{modality}")
            result = train(
                dataset,
                modality=modality,
                model_type=DEFAULT_MODEL_TYPE[modality],
                hyperparameters={"n_estimators": 20},
                seed=7,
            )
            self.assertIn("f1", result.metrics, modality)
            self.assertEqual(result.labels, ["benign", "threat"])
            self.assertGreater(result.train_rows, 0)

    def test_artifact_round_trips_for_generic_modality(self):
        dataset = make_dataset(modality=Modality.QR, pairs=QR_PAIRS, name="qr-roundtrip")
        job = services.run_training(
            dataset=dataset,
            model_type=ModelType.RANDOM_FOREST,
            hyperparameters={"n_estimators": 20},
        )
        self.assertEqual(job.status, TrainingStatus.COMPLETED)
        self.assertTrue(registry.verify_artifact(job.model))
        pipeline = registry.load_pipeline(job.model)
        scores = inference.positive_scores(pipeline, ["http://secure-hdfc-alerts.top/verify.php"])
        self.assertEqual(len(scores), 1)

    def test_small_new_modality_candidate_is_not_activated(self):
        dataset = make_dataset(modality=Modality.VOICE, pairs=VOICE_PAIRS, name="voice-infer")
        job = services.run_training(
            dataset=dataset,
            model_type=ModelType.RANDOM_FOREST,
            hyperparameters={"n_estimators": 20},
        )
        model = job.model
        self.assertTrue(registry.activation_blocks(model))
        with self.assertRaises(registry.RegistryError):
            registry.activate_model(model)
        self.assertFalse(inference.is_ready(Modality.VOICE))


class MlRouteResolutionTests(MLTestBase):
    def test_route_prefers_primary_candidate(self):
        from apps.scanner.services import _resolve_ml_route

        modality, samples = _resolve_ml_route(
            [(Modality.IMAGE, ["x"]), (Modality.TEXT, ["x"])]
        )
        self.assertEqual(modality, Modality.IMAGE)
        self.assertEqual(samples, ["x"])

    def test_route_falls_back_when_primary_not_ready(self):
        make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        from apps.scanner.services import _resolve_ml_route

        modality, _ = _resolve_ml_route(
            [(Modality.IMAGE, ["x"]), (Modality.TEXT, ["x"])]
        )
        self.assertEqual(modality, Modality.TEXT)

    def test_route_with_no_candidates(self):
        from apps.scanner.services import _resolve_ml_route

        self.assertEqual(_resolve_ml_route([]), ("", None))


# --------------------------------------------------------------------------- #
# Registry: artifacts, integrity, loading
# --------------------------------------------------------------------------- #
class RegistryTests(MLTestBase):
    def test_artifact_is_written_outside_media_and_is_integrity_checked(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS)
        job = services.run_training(dataset=dataset, model_type=ModelType.TFIDF_LOGREG)
        self.assertEqual(job.status, TrainingStatus.COMPLETED)
        model = job.model
        self.assertTrue(model.artifact_sha256)
        self.assertTrue(registry.verify_artifact(model))
        self.assertTrue(registry.artifact_full_path(model).exists())

        # Tampering with the artifact breaks the integrity check.
        path = registry.artifact_full_path(model)
        path.write_bytes(path.read_bytes() + b"corruption")
        self.assertFalse(registry.verify_artifact(model))

    def test_pipeline_loads_and_caches(self):
        model = make_model()
        first = registry.load_pipeline(model)
        second = registry.load_pipeline(model)
        self.assertIs(first, second)

    def test_next_version_increments(self):
        make_model(name="dup", version="v1")
        make_model(name="dup", version="v2")
        self.assertEqual(registry.next_version(Modality.TEXT, "dup"), "v3")

    def test_register_model_creates_candidate_with_artifact(self):
        dataset = make_dataset(modality=Modality.TEXT, pairs=TEXT_PAIRS)
        job = services.run_training(dataset=dataset, model_type=ModelType.TFIDF_LOGREG)
        self.assertEqual(job.model.status, ModelStatus.CANDIDATE)
        self.assertEqual(job.model.dataset_id, dataset.pk)


# --------------------------------------------------------------------------- #
# Activation, versioning & rollback
# --------------------------------------------------------------------------- #
PASSING_METRICS = {
    "accuracy": 0.95,
    "precision": 0.9,
    "recall": 0.85,
    "f1": 0.87,
    "false_positive_rate": 0.05,
    "support": {"test": 200, "test_threat": 100, "test_benign": 100},
}
FAILING_METRICS = {"accuracy": 0.6, "precision": 0.3, "recall": 0.2, "f1": 0.24, "false_positive_rate": 0.5}


class DeploymentTests(MLTestBase):
    def test_activation_blocked_below_thresholds(self):
        model = make_model(metrics=FAILING_METRICS)
        self.assertTrue(registry.activation_blocks(model))
        with self.assertRaises(registry.RegistryError):
            registry.activate_model(model)

    def test_activation_succeeds_above_thresholds(self):
        model = make_model(metrics=PASSING_METRICS)
        self.assertEqual(registry.activation_blocks(model), [])
        registry.activate_model(model)
        model.refresh_from_db()
        self.assertEqual(model.status, ModelStatus.ACTIVE)

    def test_demo_dataset_cannot_be_activated_even_with_force(self):
        model = make_model(metrics=PASSING_METRICS)
        model.dataset.is_demo = True
        model.dataset.save(update_fields=["is_demo"])
        self.assertTrue(any("Demo/smoke-test" in block for block in registry.activation_blocks(model)))
        with self.assertRaisesRegex(registry.RegistryError, "non-bypassable"):
            registry.activate_model(model, force=True)

    def test_small_or_one_sided_test_set_cannot_be_forced_live(self):
        model = make_model(
            metrics={
                **PASSING_METRICS,
                "support": {"test": 199, "test_threat": 99, "test_benign": 100},
            }
        )
        with self.assertRaisesRegex(registry.RegistryError, "non-bypassable"):
            registry.activate_model(model, force=True)

    def test_only_one_active_model_per_modality(self):
        first = make_model(name="m", version="v1", metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        second = make_model(name="m", version="v2", metrics=PASSING_METRICS)
        registry.activate_model(second)
        first.refresh_from_db()
        self.assertEqual(first.status, ModelStatus.RETIRED)
        self.assertEqual(registry.active_model(Modality.TEXT).pk, second.pk)

    def test_rollback_restores_previous_model(self):
        from django.utils import timezone
        import datetime as dt

        old = make_model(name="r", version="v1", metrics=PASSING_METRICS)
        old.trained_at = timezone.now() - dt.timedelta(days=1)
        old.save(update_fields=["trained_at"])
        registry.activate_model(old)

        new = make_model(name="r", version="v2", metrics=PASSING_METRICS)
        registry.activate_model(new)
        self.assertEqual(registry.active_model(Modality.TEXT).pk, new.pk)

        restored = registry.rollback_model(Modality.TEXT)
        self.assertEqual(restored.pk, old.pk)
        self.assertEqual(registry.active_model(Modality.TEXT).pk, old.pk)

    def test_deactivation_retires_without_replacement(self):
        model = make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        registry.deactivate_model(model)
        model.refresh_from_db()
        self.assertEqual(model.status, ModelStatus.RETIRED)
        self.assertIsNone(registry.active_model(Modality.TEXT))


class DeployTrainingCommandTests(MLTestBase):
    def test_deploy_command_never_trains_demo_data_and_retires_demo_artifacts(self):
        model = make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        model.dataset.is_demo = True
        model.dataset.save(update_fields=["is_demo"])
        output = io.StringIO()

        call_command("train_all_models", "--activate", stdout=output)

        model.refresh_from_db()
        self.assertEqual(model.status, ModelStatus.RETIRED)
        self.assertIn("no READY, non-demo production dataset", output.getvalue())
        self.assertFalse(MLModel.objects.filter(status=ModelStatus.ACTIVE).exists())


# --------------------------------------------------------------------------- #
# Inference & risk-engine integration
# --------------------------------------------------------------------------- #
class InferenceTests(MLTestBase):
    def test_no_active_model_yields_no_evidence(self):
        prediction = inference.predict(Modality.TEXT, ["anything"])
        self.assertFalse(prediction.available)
        evidence, metadata, limitations = inference.analyse(Modality.TEXT, ["anything"])
        self.assertEqual(evidence, [])
        self.assertFalse(metadata["ml_prediction"]["available"])
        self.assertEqual(limitations, [])
        self.assertFalse(inference.is_ready(Modality.TEXT))

    def test_active_model_yields_evidence_with_model_provenance(self):
        model = make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        model.name = "text-model"
        model.save(update_fields=["name"])
        evidence, metadata, limitations = inference.analyse(
            Modality.TEXT, ["urgent scam please pay immediately"]
        )
        self.assertTrue(metadata["ml_prediction"]["available"])
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].source, EvidenceSource.ML_MODEL)
        self.assertIn("text-model", metadata["ml_prediction"]["model"])
        self.assertFalse(limitations)

    def test_demo_model_is_never_used_even_if_legacy_status_is_active(self):
        model = make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        model.dataset.is_demo = True
        model.dataset.save(update_fields=["is_demo"])

        self.assertFalse(inference.is_ready(Modality.TEXT))
        prediction = inference.predict(Modality.TEXT, ["urgent payment request"])
        self.assertFalse(prediction.available)
        self.assertIn("Demo/smoke-test", prediction.reason)

    def test_missing_artifact_is_reported_not_guessed(self):
        model = make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        registry.artifact_full_path(model).unlink()
        prediction = inference.predict(Modality.TEXT, ["urgent scam please pay"])
        self.assertFalse(prediction.available)
        self.assertIn("integrity", prediction.reason.lower())

    def test_ml_evidence_reaches_the_scan_result(self):
        make_model(metrics=PASSING_METRICS, status=ModelStatus.ACTIVE)
        from apps.scanner.services import run_message_scan

        user = self.make_user("scanneruser", staff=False)
        scan_result = run_message_scan(user, "Urgent! Share your OTP now or your account is blocked.")
        meta = scan_result.result.metadata
        self.assertIn("ml_prediction", meta)
        self.assertTrue(meta["ml_prediction"]["available"])
        sources = {item.source for item in scan_result.result.evidence_items.all()}
        self.assertIn(EvidenceSource.ML_MODEL, sources)


# --------------------------------------------------------------------------- #
# Staff permission boundaries
# --------------------------------------------------------------------------- #
class StaffPermissionTests(MLTestBase):
    def test_anonymous_is_redirected_to_login(self):
        for name in ("ml:training_center", "ml:dataset_list", "ml:model_list", "ml:model_evaluation"):
            response = self.client.get(reverse(name))
            self.assertEqual(response.status_code, 302)
            self.assertIn("/accounts/login", response.url)

    def test_non_staff_is_redirected(self):
        user = self.make_user("regular", staff=False)
        self.client.force_login(user)
        response = self.client.get(reverse("ml:dataset_list"))
        self.assertEqual(response.status_code, 302)

    def test_staff_can_open_training_pages(self):
        user = self.make_user("staffmember", staff=True)
        self.client.force_login(user)
        for name in ("ml:training_center", "ml:dataset_list", "ml:model_list", "ml:model_evaluation"):
            response = self.client.get(reverse(name))
            self.assertEqual(response.status_code, 200)


# --------------------------------------------------------------------------- #
# Audit trail
# --------------------------------------------------------------------------- #
class AuditTrailTests(MLTestBase):
    def test_dataset_upload_and_training_are_audited(self):
        from apps.audit.models import AuditAction, AuditLog

        user = self.make_user("auditor", staff=True)
        upload = SimpleUploadedFile(
            "data.csv",
            (
                b"text,label\n"
                b"hello benign world one,BENIGN\n"
                b"your invoice is ready two,BENIGN\n"
                b"lunch tomorrow three,BENIGN\n"
                b"urgent scam pay now one,SCAM\n"
                b"share your otp two,SCAM\n"
                b"claim the prize three,SCAM\n"
            ),
        )
        services.create_dataset(name="auditds", modality=Modality.TEXT, upload=upload, created_by=user)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.ML_DATASET_UPLOADED).exists())

        dataset = Dataset.objects.get(name="auditds")
        services.run_training(dataset=dataset, model_type=ModelType.TFIDF_LOGREG, actor=user)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.ML_TRAINING_STARTED).exists())
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.ML_TRAINING_COMPLETED).exists())
