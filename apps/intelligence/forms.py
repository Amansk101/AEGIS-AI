"""Forms for user threat reports and administrator indicator management."""

from __future__ import annotations

from django import forms
from django.utils import timezone

from apps.core.forms import AegisFormMixin
from apps.risk_engine.constants import ScanType

from .models import DatasetSample, ThreatIndicator, ThreatReport


class ThreatReportForm(AegisFormMixin, forms.ModelForm):
    """User-facing submission. Never promotes anything on its own."""

    required_fields = {"indicator_type", "value"}

    class Meta:
        model = ThreatReport
        fields = ["indicator_type", "value", "description"]
        widgets = {
            "value": forms.TextInput(attrs={"placeholder": "e.g. http://example-verify.com or name@provider"}),
            "description": forms.Textarea(
                attrs={
                    "rows": 4,
                    "maxlength": 2000,
                    "placeholder": (
                        "What happened? Do not include OTPs, PINs, passwords or card numbers."
                    ),
                }
            ),
        }
        labels = {
            "indicator_type": "What are you reporting?",
            "value": "The domain, link, number or UPI ID",
        }

    def clean_value(self):
        value = (self.cleaned_data["value"] or "").strip()
        if len(value) < 4:
            raise forms.ValidationError("Please provide the full value you want to report.")
        return value[:2048]


class ThreatIndicatorForm(AegisFormMixin, forms.ModelForm):
    """Administrator-facing form: created indicators are verified immediately."""

    required_fields = {"indicator_type", "value"}

    tags_input = forms.CharField(
        label="Tags (optional)",
        required=False,
        help_text="Comma-separated labels, e.g. banking, sms, campaign-2026.",
        widget=forms.TextInput(attrs={"placeholder": "banking, sms"}),
    )

    class Meta:
        model = ThreatIndicator
        fields = ["indicator_type", "value", "title", "description", "confidence", "expires_at"]
        widgets = {
            "value": forms.TextInput(attrs={"placeholder": "domain, URL, phone number, UPI ID or pattern text"}),
            "title": forms.TextInput(attrs={"placeholder": "Short human-readable name"}),
            "description": forms.Textarea(attrs={"rows": 3, "maxlength": 2000}),
            "confidence": forms.NumberInput(attrs={"min": 0, "max": 1, "step": 0.05}),
            "expires_at": forms.DateTimeInput(
                attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"
            ),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["expires_at"].input_formats = ["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M"]
        if self.instance and self.instance.expires_at:
            self.initial["expires_at"] = timezone.localtime(self.instance.expires_at).strftime(
                "%Y-%m-%dT%H:%M"
            )
        self.initial.setdefault("confidence", 0.8)

    def clean_expires_at(self):
        value = self.cleaned_data.get("expires_at")
        if value and value <= timezone.now():
            raise forms.ValidationError("The expiry date must be in the future.")
        return value

    def clean_tags_input(self):
        raw = self.cleaned_data.get("tags_input") or ""
        return [tag.strip()[:40] for tag in raw.split(",") if tag.strip()][:12]

    def save(self, commit: bool = True):
        indicator = super().save(commit=False)
        indicator.tags = self.cleaned_data.get("tags_input") or []
        if commit:
            indicator.save()
        return indicator


class DatasetSampleForm(AegisFormMixin, forms.ModelForm):
    required_fields = {"input_type", "safe_text", "label"}

    input_type = forms.ChoiceField(choices=ScanType.choices, label="Input type")
    indicators_input = forms.CharField(
        label="Expected indicators (optional)",
        required=False,
        help_text="Comma-separated category codes, e.g. OTP_REQUEST, LOOKALIKE_DOMAIN.",
        widget=forms.TextInput(attrs={"placeholder": "OTP_REQUEST, KYC_UPDATE_REQUEST"}),
    )

    class Meta:
        model = DatasetSample
        fields = ["input_type", "safe_text", "label", "scam_category", "data_source", "notes"]
        widgets = {
            "safe_text": forms.Textarea(
                attrs={
                    "rows": 4,
                    "maxlength": 4000,
                    "placeholder": "Redacted or synthetic sample content (never raw OTPs, PINs or PII).",
                }
            ),
            "scam_category": forms.TextInput(attrs={"placeholder": "e.g. Fake Bank KYC"}),
            "data_source": forms.TextInput(attrs={"placeholder": "e.g. curated, red-team"}),
            "notes": forms.TextInput(attrs={"placeholder": "Optional notes"}),
        }

    def clean_indicators_input(self):
        raw = self.cleaned_data.get("indicators_input") or ""
        return [item.strip().upper()[:64] for item in raw.split(",") if item.strip()][:12]

    def save(self, commit: bool = True):
        sample = super().save(commit=False)
        sample.evidence_indicators = self.cleaned_data.get("indicators_input") or []
        if commit:
            sample.save()
        return sample
