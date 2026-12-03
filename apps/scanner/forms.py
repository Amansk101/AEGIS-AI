"""Forms for the six AEGIS AI scanners.

Every form validates at the boundary: type, size, length and obvious secret
material. Forms never ask for an OTP, PIN, password or card number, and they
refuse input that clearly contains one.
"""

from __future__ import annotations

import os
import re

from django import forms
from django.conf import settings

from apps.core.forms import AegisFormMixin

from .models import ScanFeedback

SECRET_PATTERNS = [
    re.compile(r"\botp\b\s*[:=\-]?\s*\d{4,8}", re.IGNORECASE),
    re.compile(r"\b(?:upi\s*)?pin\b\s*[:=\-]?\s*\d{4,6}", re.IGNORECASE),
    re.compile(r"\bcvv\b\s*[:=\-]?\s*\d{3,4}", re.IGNORECASE),
    re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b"),
]


def _reject_secrets(value: str) -> str:
    for pattern in SECRET_PATTERNS:
        if pattern.search(value or ""):
            raise forms.ValidationError(
                "This looks like it contains a real OTP, PIN, CVV or card number. "
                "Remove it before scanning — AEGIS AI never needs your secrets."
            )
    return value


ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_AUDIO_EXTENSIONS = {".mp3", ".wav", ".ogg", ".webm", ".m4a", ".flac"}


def _validate_upload(
    upload,
    *,
    allowed_types: list[str],
    allowed_extensions: set[str],
    max_size: int,
    kind: str,
):
    if upload is None:
        return upload
    if upload.size > max_size:
        raise forms.ValidationError(
            f"The {kind} is larger than the {max_size // (1024 * 1024)} MB limit."
        )
    ext = os.path.splitext(upload.name or "")[1].lower()
    if ext and ext not in allowed_extensions:
        readable_ext = ", ".join(sorted(e.lstrip(".").upper() for e in allowed_extensions))
        raise forms.ValidationError(f"Unsupported file extension. Allowed: {readable_ext}.")
    content_type = (getattr(upload, "content_type", "") or "").lower()
    if allowed_types and content_type and content_type not in allowed_types:
        if not (kind == "audio recording" and content_type == "application/octet-stream" and ext in allowed_extensions):
            readable = ", ".join(sorted({item.split("/")[-1].upper() for item in allowed_types}))
            raise forms.ValidationError(f"Unsupported file type. Allowed: {readable}.")
    return upload


class MessageScanForm(AegisFormMixin, forms.Form):
    required_fields = {"text"}

    text = forms.CharField(
        label="Message content",
        widget=forms.Textarea(
            attrs={
                "rows": 8,
                "maxlength": settings.MAX_TEXT_INPUT_LENGTH,
                "placeholder": (
                    "Paste the SMS, WhatsApp message, e-mail body or bank alert here.\n"
                    "Do not include OTPs, PINs, passwords or card numbers."
                ),
                "data-char-counter": "message-counter",
            }
        ),
    )
    label = forms.CharField(
        label="Label (optional)",
        required=False,
        max_length=160,
        widget=forms.TextInput(attrs={"placeholder": "e.g. Suspicious bank SMS"}),
    )

    def clean_text(self):
        value = (self.cleaned_data["text"] or "").strip()
        if len(value) < 20:
            raise forms.ValidationError("Please paste at least 20 characters so AEGIS AI has something to analyse.")
        if len(value) > settings.MAX_TEXT_INPUT_LENGTH:
            raise forms.ValidationError("The message is too long to analyse in one request.")
        return _reject_secrets(value)


class URLScanForm(AegisFormMixin, forms.Form):
    required_fields = {"url"}

    url = forms.CharField(
        label="Link to analyse",
        max_length=2048,
        widget=forms.TextInput(attrs={"placeholder": "https://example.com/verify-account"}),
    )
    label = forms.CharField(
        label="Label (optional)", required=False, max_length=160,
        widget=forms.TextInput(attrs={"placeholder": "e.g. Prize notification link"}),
    )

    def clean_url(self):
        value = (self.cleaned_data["url"] or "").strip()
        if not value:
            raise forms.ValidationError("Please enter a link.")
        if " " in value:
            raise forms.ValidationError("A link cannot contain spaces. Paste one address at a time.")
        return value


class UPIScanForm(AegisFormMixin, forms.Form):
    upi_id = forms.CharField(
        label="UPI ID (optional)",
        required=False,
        max_length=256,
        widget=forms.TextInput(attrs={"placeholder": "name@provider"}),
    )
    context = forms.CharField(
        label="Request text or notes (optional)",
        required=False,
        widget=forms.Textarea(
            attrs={
                "rows": 5,
                "maxlength": settings.MAX_TEXT_INPUT_LENGTH,
                "placeholder": (
                    "Paste the collect-request message or describe what you were asked to do.\n"
                    "Never enter your UPI PIN."
                ),
            }
        ),
    )
    label = forms.CharField(
        label="Label (optional)", required=False, max_length=160,
        widget=forms.TextInput(attrs={"placeholder": "e.g. Refund collect request"}),
    )

    def clean(self):
        cleaned = super().clean()
        upi_id = (cleaned.get("upi_id") or "").strip()
        context = (cleaned.get("context") or "").strip()
        if not upi_id and not context:
            raise forms.ValidationError("Provide a UPI ID, the request text, or both.")
        if context:
            cleaned["context"] = _reject_secrets(context)
        return cleaned


class _ImageUploadForm(AegisFormMixin, forms.Form):
    image = forms.FileField(
        label="Image file",
        widget=forms.ClearableFileInput(
            attrs={"accept": "image/png,image/jpeg,image/webp", "data-file-input": "#upload-preview"}
        ),
    )
    label = forms.CharField(
        label="Label (optional)", required=False, max_length=160,
        widget=forms.TextInput(attrs={"placeholder": "e.g. Fake payment screenshot"}),
    )

    def clean_image(self):
        upload = _validate_upload(
            self.cleaned_data.get("image"),
            allowed_types=settings.ALLOWED_IMAGE_TYPES,
            allowed_extensions=ALLOWED_IMAGE_EXTENSIONS,
            max_size=settings.MAX_IMAGE_UPLOAD_SIZE,
            kind="image",
        )
        if upload is not None:
            try:
                from PIL import Image

                upload.seek(0)
                with Image.open(upload) as img:
                    img.verify()
                upload.seek(0)
            except Exception as exc:
                raise forms.ValidationError("The uploaded file is not a valid PNG, JPEG or WEBP image.") from exc
        return upload


class ScreenshotScanForm(_ImageUploadForm):
    pass


class QRScanForm(_ImageUploadForm):
    pass


class VoiceScanForm(AegisFormMixin, forms.Form):
    audio = forms.FileField(
        label="Audio recording",
        widget=forms.ClearableFileInput(
            attrs={
                "accept": "audio/*,video/mp4,application/octet-stream",
                "data-file-input": "#upload-preview",
            }
        ),
    )
    label = forms.CharField(
        label="Label (optional)", required=False, max_length=160,
        widget=forms.TextInput(attrs={"placeholder": "e.g. Suspicious bank call"}),
    )

    def clean_audio(self):
        return _validate_upload(
            self.cleaned_data.get("audio"),
            allowed_types=settings.ALLOWED_AUDIO_TYPES,
            allowed_extensions=ALLOWED_AUDIO_EXTENSIONS,
            max_size=settings.MAX_AUDIO_UPLOAD_SIZE,
            kind="audio recording",
        )


class ScanFeedbackForm(AegisFormMixin, forms.Form):
    verdict = forms.ChoiceField(
        choices=ScanFeedback.Verdict.choices,
        widget=forms.RadioSelect,
        label="Was this assessment accurate?",
    )
    note = forms.CharField(
        required=False,
        max_length=400,
        label="Optional note",
        widget=forms.TextInput(attrs={"placeholder": "Optional context (never include OTPs or PINs)"}),
    )

    def clean_note(self):
        return _reject_secrets((self.cleaned_data.get("note") or "").strip())


class CorrectionForm(AegisFormMixin, forms.Form):
    """Used to correct OCR text or a transcript before re-analysis."""

    required_fields = {"text"}

    text = forms.CharField(
        label="Corrected text",
        widget=forms.Textarea(
            attrs={"rows": 8, "maxlength": settings.MAX_TEXT_INPUT_LENGTH}
        ),
    )

    def clean_text(self):
        value = (self.cleaned_data["text"] or "").strip()
        if len(value) < 20:
            raise forms.ValidationError("Please provide at least 20 characters.")
        return _reject_secrets(value)
