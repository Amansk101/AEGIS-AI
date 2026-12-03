"""Tests for the six AEGIS AI scanners: detectors, orchestration and views."""

from __future__ import annotations

import tempfile
from io import BytesIO
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from apps.core.storage import private_media_storage
from apps.intelligence.models import ThreatIndicator
from apps.notifications.models import Notification
from apps.risk_engine.constants import IndicatorCategory, RiskLevel, ScanType

from . import services
from .detectors import message as message_detector
from .detectors import qr as qr_detector
from .detectors import upi as upi_detector
from .detectors import url as url_detector
from .forms import MessageScanForm
from .models import Scan, ScanResult, ScanStatus, UploadedFile

User = get_user_model()

SCAM_MESSAGE = (
    "Dear customer, your KYC is pending. Please share the OTP immediately or your "
    "account will be blocked within 24 hours."
)
SAFE_MESSAGE = (
    "Hi, this is a reminder that our team meeting has moved to Thursday at 4pm. "
    "See you then, thanks."
)


def _png_upload(name: str = "evidence.png") -> SimpleUploadedFile:
    from PIL import Image

    buffer = BytesIO()
    Image.new("RGB", (32, 32), "white").save(buffer, format="PNG")
    return SimpleUploadedFile(name, buffer.getvalue(), content_type="image/png")


class DetectorTests(SimpleTestCase):
    """The detectors are pure functions: no database, no network."""

    def test_message_too_short_is_not_analysed(self):
        result = message_detector.analyse_message("hi")
        self.assertFalse(result.analyzed)
        self.assertTrue(result.limitations)

    def test_message_detects_correlated_otp_request(self):
        result = message_detector.analyse_message(SCAM_MESSAGE)
        self.assertTrue(result.analyzed)
        categories = {item.category for item in result.evidence}
        self.assertIn(IndicatorCategory.OTP_REQUEST, categories)

    def test_single_keyword_is_not_enough(self):
        # "one time password" appears, but there is no request/pressure verb
        # anywhere near it, so no OTP indicator may be raised.
        text = (
            "The one time password validity period for each login session is about "
            "ten minutes on our platform."
        )
        result = message_detector.analyse_message(text, scan_urls=False)
        categories = {item.category for item in result.evidence}
        self.assertNotIn(IndicatorCategory.OTP_REQUEST, categories)

    def test_url_detects_shortener(self):
        result = url_detector.analyse_url("http://bit.ly/abc123", check_reputation=False)
        self.assertTrue(result.analyzed)
        categories = {item.category for item in result.evidence}
        self.assertIn(IndicatorCategory.URL_SHORTENER, categories)

    def test_url_detects_raw_ip_host(self):
        result = url_detector.analyse_url("http://192.168.1.10/login", check_reputation=False)
        categories = {item.category for item in result.evidence}
        self.assertIn(IndicatorCategory.IP_HOST_URL, categories)
        self.assertIn(IndicatorCategory.INSECURE_TRANSPORT, categories)

    def test_url_never_resolves_the_address(self):
        # analyse_url must be a pure string operation; no socket call is made.
        with mock.patch("socket.socket") as fake_socket:
            url_detector.analyse_url("https://example.com/login", check_reputation=False)
        fake_socket.assert_not_called()

    def test_upi_requires_input(self):
        result = upi_detector.analyse_upi("", context_text="")
        self.assertFalse(result.analyzed)

    def test_upi_rejects_malformed_id(self):
        result = upi_detector.analyse_upi("not-a-valid-upi-id")
        self.assertFalse(result.analyzed)

    def test_upi_accepts_well_formed_id(self):
        result = upi_detector.analyse_upi("someone@okaxis")
        self.assertTrue(result.analyzed)
        self.assertEqual(result.metadata.get("upi_id"), "someone@okaxis")

    def test_qr_without_decoded_payload_is_not_analysed(self):
        result = qr_detector.analyse_qr("does-not-exist.png")
        self.assertFalse(result.analyzed)


class ScannerServiceTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("scanner-user", password="S3cure-password!")
        self._tmp = tempfile.mkdtemp()
        self._patch = mock.patch.object(private_media_storage, "location", self._tmp)
        self._patch.start()
        self.addCleanup(self._patch.stop)

    def test_message_scan_persists_result_and_audit(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        self.assertEqual(scan.status, ScanStatus.COMPLETED)
        self.assertTrue(scan.is_completed)
        result = scan.result
        self.assertIsInstance(result, ScanResult)
        self.assertIn(result.risk_level, {RiskLevel.HIGH, RiskLevel.CRITICAL})
        self.assertGreaterEqual(result.risk_score, 45)
        self.assertTrue(result.indicators)
        self.assertTrue(result.evidence_items.exists())
        self.assertTrue(Notification.objects.filter(user=self.user, scan=scan).exists())

    def test_message_scan_masks_digits_in_preview(self):
        scan = services.run_message_scan(
            self.user,
            "Please call back on 9876543210 regarding your pending account verification request.",
        )
        self.assertNotIn("9876543210", scan.input_preview)

    def test_benign_message_is_not_high_risk(self):
        scan = services.run_message_scan(self.user, SAFE_MESSAGE)
        self.assertNotIn(scan.result.risk_level, {RiskLevel.HIGH, RiskLevel.CRITICAL})

    def test_repeated_submissions_produce_stable_reference_ids(self):
        first = services.run_message_scan(self.user, SCAM_MESSAGE)
        second = services.run_message_scan(self.user, SCAM_MESSAGE)
        self.assertNotEqual(first.reference_id, second.reference_id)
        self.assertEqual(first.result.risk_score, second.result.risk_score)

    def test_screenshot_scan_without_ocr_returns_needs_review(self):
        scan = services.run_screenshot_scan(self.user, _png_upload())
        # Either OCR is unavailable or it cannot read a blank image; in both
        # cases AEGIS AI must refuse to guess.
        self.assertEqual(scan.result.risk_level, RiskLevel.NEEDS_REVIEW)
        self.assertTrue(scan.files.exists())

    def test_screenshot_scan_with_corrected_text_is_analysed(self):
        scan = services.run_screenshot_scan(
            self.user, _png_upload(), corrected_text=SCAM_MESSAGE
        )
        self.assertIn(scan.result.risk_level, {RiskLevel.HIGH, RiskLevel.CRITICAL})
        self.assertEqual(scan.result.metadata.get("analyzed_text_source"), "user_corrected")

    def test_voice_scan_with_corrected_transcript_is_analysed(self):
        audio = SimpleUploadedFile("call.mp3", b"not real audio", content_type="audio/mpeg")
        scan = services.run_voice_scan(
            self.user, audio, corrected_transcript=SCAM_MESSAGE
        )
        self.assertIn(scan.result.risk_level, {RiskLevel.HIGH, RiskLevel.CRITICAL})
        self.assertTrue(
            any("transcript you supplied" in item.lower() for item in scan.result.limitations)
        )

    def test_qr_scan_returns_needs_review_when_undecodable(self):
        scan = services.run_qr_scan(self.user, _png_upload("code.png"))
        self.assertEqual(scan.result.risk_level, RiskLevel.NEEDS_REVIEW)

    def test_upi_scan_with_context_runs_message_rules(self):
        scan = services.run_upi_scan(
            self.user,
            upi_id="someone@okaxis",
            context=(
                "This is a refund collect request. Please approve the request and share "
                "your UPI PIN immediately to receive the money."
            ),
        )
        self.assertTrue(scan.result.indicators)

    def test_verified_indicator_raises_score(self):
        # Only administrator-verified indicators ever contribute evidence.
        ThreatIndicator.objects.create(
            indicator_type=ThreatIndicator.IndicatorType.PHISHING_DOMAIN,
            value="known-bad.com",
            title="Reported phishing host",
            verification_status=ThreatIndicator.VerificationStatus.VERIFIED,
        )
        scan = services.run_message_scan(
            self.user,
            "Urgent: your account will be blocked. Verify your details at "
            "https://known-bad.com/login immediately to avoid suspension.",
        )
        categories = set(scan.result.evidence_items.values_list("category", flat=True))
        self.assertIn(IndicatorCategory.EXTERNAL_REPUTATION_HIT, categories)

    def test_reanalyse_requires_ownership(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        intruder = User.objects.create_user("intruder", password="S3cure-password!")
        with self.assertRaises(PermissionError):
            services.reanalyse_scan(intruder, scan, SCAM_MESSAGE)

    def test_delete_scan_removes_upload(self):
        scan = services.run_screenshot_scan(self.user, _png_upload("shot.png"))
        stored = scan.files.first()
        self.assertIsNotNone(stored)
        path = stored.file.path
        services.delete_scan(self.user, scan)
        self.assertFalse(Scan.objects.filter(pk=scan.pk).exists())
        import os

        self.assertFalse(os.path.exists(path))

    def test_uploaded_file_has_retention_deadline(self):
        scan = services.run_screenshot_scan(self.user, _png_upload())
        stored = scan.files.first()
        self.assertIsNotNone(stored.expires_at)


class ScannerViewTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("member", password="S3cure-password!")
        self.other = User.objects.create_user("other", password="S3cure-password!")
        self.staff = User.objects.create_user(
            "staff", password="S3cure-password!", is_staff=True
        )
        self._tmp = tempfile.mkdtemp()
        self._patch = mock.patch.object(private_media_storage, "location", self._tmp)
        self._patch.start()
        self.addCleanup(self._patch.stop)

    def test_scanner_requires_authentication(self):
        response = self.client.get(reverse("scanner:centre"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response.url)

    def test_centre_renders_for_member(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("scanner:centre"))
        self.assertEqual(response.status_code, 200)

    def test_message_scan_creates_scan_and_redirects(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("scanner:message"), {"text": SCAM_MESSAGE})
        scan = Scan.objects.get(user=self.user)
        self.assertRedirects(
            response, reverse("scanner:result", kwargs={"reference_id": scan.reference_id})
        )

    def test_form_rejects_embedded_secret(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("scanner:message"),
            {"text": "Kindly confirm your OTP: 123456 for the pending transaction now."},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Scan.objects.filter(user=self.user).exists())

    def test_other_users_report_is_forbidden(self):
        scan = services.run_message_scan(self.other, SCAM_MESSAGE)
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("scanner:result", kwargs={"reference_id": scan.reference_id})
        )
        self.assertEqual(response.status_code, 403)

    def test_staff_can_view_any_report(self):
        scan = services.run_message_scan(self.other, SCAM_MESSAGE)
        self.client.force_login(self.staff)
        response = self.client.get(
            reverse("scanner:result", kwargs={"reference_id": scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)

    def test_result_page_lists_evidence(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("scanner:result", kwargs={"reference_id": scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, scan.reference_id)

    def test_status_api_hides_other_users_scans(self):
        scan = services.run_message_scan(self.other, SCAM_MESSAGE)
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("scanner:status", kwargs={"reference_id": scan.reference_id})
        )
        self.assertEqual(response.status_code, 403)

    def test_status_api_returns_owner_payload(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("scanner:status", kwargs={"reference_id": scan.reference_id})
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["reference_id"], scan.reference_id)

    def test_private_upload_is_owner_only(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        stored = services._store_upload(
            self.user, scan, _png_upload("private.png"), UploadedFile.Kind.IMAGE
        )
        self.client.force_login(self.other)
        response = self.client.get(reverse("scanner:upload", kwargs={"pk": stored.pk}))
        self.assertEqual(response.status_code, 403)

    def test_owner_can_download_private_upload(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        stored = services._store_upload(
            self.user, scan, _png_upload("private.png"), UploadedFile.Kind.IMAGE
        )
        self.client.force_login(self.user)
        response = self.client.get(reverse("scanner:upload", kwargs={"pk": stored.pk}))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "private, no-store")

    def test_history_only_lists_own_scans(self):
        services.run_message_scan(self.user, SCAM_MESSAGE)
        services.run_message_scan(self.other, SCAM_MESSAGE)
        self.client.force_login(self.user)
        response = self.client.get(reverse("scanner:history"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["page_obj"].object_list), 1)


class ScannerFormTests(SimpleTestCase):
    def test_message_form_requires_usable_length(self):
        form = MessageScanForm({"text": "too short"})
        self.assertFalse(form.is_valid())
        self.assertIn("text", form.errors)

    def test_message_form_accepts_realistic_input(self):
        form = MessageScanForm({"text": SCAM_MESSAGE})
        self.assertTrue(form.is_valid())

    def test_scan_type_labels_are_stable(self):
        self.assertEqual(ScanType.MESSAGE.label, "Message Scan")
        self.assertEqual(ScanType.UPI.label, "UPI Request Analysis")


class UpgradeFeaturesTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("upg-user", password="S3cure-password!")
        self.other = User.objects.create_user("upg-other", password="S3cure-password!")
        self._tmp = tempfile.mkdtemp()
        self._patch = mock.patch.object(private_media_storage, "location", self._tmp)
        self._patch.start()
        self.addCleanup(self._patch.stop)

    def test_typosquatting_and_url_breakdown_detected(self):
        result = url_detector.analyse_url("https://sb1-verify.com/login", check_reputation=False)
        categories = {item.category for item in result.evidence}
        self.assertIn(IndicatorCategory.LOOKALIKE_DOMAIN, categories)
        self.assertIn("url_breakdown", result.metadata)
        self.assertEqual(result.metadata["url_breakdown"]["scheme"], "https")

    def test_reputation_ssrf_guard_blocks_private_targets(self):
        from .detectors import reputation

        self.assertFalse(reputation.is_safe_public_url("http://127.0.0.1/admin"))
        self.assertFalse(reputation.is_safe_public_url("http://192.168.1.1/login"))
        self.assertFalse(reputation.is_safe_public_url("http://localhost:8000/"))
        self.assertFalse(reputation.is_safe_public_url("file:///etc/passwd"))
        self.assertTrue(reputation.is_safe_public_url("https://example.com/verify"))

    def test_reputation_virustotal_and_urlhaus_mocked(self):
        from django.test import override_settings
        from .detectors import reputation

        with override_settings(
            GOOGLE_SAFE_BROWSING_API_KEY="",
            VIRUSTOTAL_API_KEY="vt-test-key",
            URLHAUS_ENABLED=True,
        ):
            with mock.patch.object(reputation, "_virustotal_lookup", return_value=(True, True, "3 malicious")):
                with mock.patch.object(reputation, "_urlhaus_lookup", return_value=(False, True, "")):
                    res = reputation.check_url_reputation("https://evil-phish.example/login")
        self.assertTrue(res.metadata["reputation_checked"])
        self.assertIn("VirusTotal", res.metadata["reputation_providers"])
        self.assertTrue(any(e.category == IndicatorCategory.EXTERNAL_REPUTATION_HIT for e in res.evidence))

    def test_voice_and_image_upload_validation(self):
        from .forms import ScreenshotScanForm, VoiceScanForm

        bad_img = SimpleUploadedFile("fake.png", b"not-an-image", content_type="image/png")
        img_form = ScreenshotScanForm(files={"image": bad_img})
        self.assertFalse(img_form.is_valid())
        self.assertIn("image", img_form.errors)

        bad_audio = SimpleUploadedFile("malware.exe", b"MZ", content_type="application/octet-stream")
        audio_form = VoiceScanForm(files={"audio": bad_audio})
        self.assertFalse(audio_form.is_valid())
        self.assertIn("audio", audio_form.errors)

    def test_private_upload_preserves_audio_extension(self):
        audio = SimpleUploadedFile("call.mp3", b"ID3fake", content_type="audio/mpeg")
        scan = services.run_voice_scan(self.user, audio, corrected_transcript=SCAM_MESSAGE)
        stored = scan.files.first()
        self.assertTrue(stored.file.name.endswith(".mp3"))

    def test_rogue_trace_persisted_and_feedback_recorded(self):
        scan = services.run_message_scan(self.user, SCAM_MESSAGE)
        self.assertIn("rogue_trace", scan.result.metadata)
        self.assertEqual(scan.result.metadata["rogue_trace"]["protocol"], "ROGUE/1.0")

        self.client.force_login(self.user)
        response = self.client.post(
            reverse("scanner:feedback", kwargs={"reference_id": scan.reference_id}),
            {"verdict": "CORRECT", "note": "Accurate OTP scam detection"},
        )
        self.assertRedirects(response, reverse("scanner:result", kwargs={"reference_id": scan.reference_id}))
        self.assertEqual(scan.feedback_entries.count(), 1)

        self.client.force_login(self.other)
        forbidden = self.client.post(
            reverse("scanner:feedback", kwargs={"reference_id": scan.reference_id}),
            {"verdict": "INCORRECT"},
        )
        self.assertEqual(forbidden.status_code, 403)

    def test_history_search_and_risk_filter(self):
        s1 = services.run_message_scan(self.user, SCAM_MESSAGE, label="Bank KYC alert")
        services.run_message_scan(self.user, SAFE_MESSAGE, label="Team sync")
        self.client.force_login(self.user)
        resp = self.client.get(reverse("scanner:history"), {"q": "Bank KYC", "risk": s1.result.risk_level})
        self.assertEqual(resp.status_code, 200)
        refs = [s.reference_id for s in resp.context["page_obj"]]
        self.assertEqual(refs, [s1.reference_id])
