"""Staff-only forms for the AI Training Center."""

from __future__ import annotations

from django import forms
from django.conf import settings

from apps.core.forms import AegisFormMixin

from .constants import DatasetStatus, Modality, ModelType
from .datasets import SUPPORTED_EXTENSIONS
from .models import Dataset

MAX_BYTES = int(getattr(settings, "ML_MAX_DATASET_BYTES", 50 * 1024 * 1024))


class DatasetUploadForm(AegisFormMixin, forms.Form):
    """Upload a labelled corpus with full provenance metadata (spec §2, §15)."""

    required_fields = {"name", "modality", "file"}

    name = forms.CharField(max_length=160, label="Dataset name")
    version = forms.CharField(max_length=40, initial="v1", label="Version")
    modality = forms.ChoiceField(choices=Modality.choices, label="Modality")
    description = forms.CharField(
        required=False, widget=forms.Textarea(attrs={"rows": 3, "maxlength": 2000})
    )
    source = forms.CharField(
        max_length=240,
        required=False,
        label="Source",
        help_text="Where the data came from (required for provenance).",
    )
    license = forms.CharField(max_length=160, required=False, label="License / usage terms")
    collection_date = forms.DateField(
        required=False, widget=forms.DateInput(attrs={"type": "date"}), label="Collection date"
    )
    labeling_method = forms.CharField(
        max_length=240, required=False, label="Labelling method",
        help_text="e.g. manual review, vendor-provided labels.",
    )
    intended_use = forms.CharField(max_length=240, required=False, label="Intended use")
    known_limitations = forms.CharField(
        required=False, widget=forms.Textarea(attrs={"rows": 2, "maxlength": 1000})
    )
    file = forms.FileField(
        label="Dataset file",
        help_text="CSV, JSON, JSONL or TXT. ZIP archives must contain a structured manifest.",
    )
    text_column = forms.CharField(max_length=80, required=False, label="Text column (optional)")
    label_column = forms.CharField(max_length=80, required=False, label="Label column (optional)")
    default_label = forms.CharField(
        max_length=40, required=False, label="Default label",
        help_text="Applied when a record has no label of its own.",
    )

    def clean_file(self):
        upload = self.cleaned_data["file"]
        name = (upload.name or "").lower()
        extension = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if extension not in SUPPORTED_EXTENSIONS:
            raise forms.ValidationError(
                f"Unsupported file type '{extension or name}'. Allowed: "
                f"{', '.join(sorted(SUPPORTED_EXTENSIONS))}."
            )
        if upload.size > MAX_BYTES:
            raise forms.ValidationError(
                f"The file is {upload.size / (1024 * 1024):.1f} MB which exceeds the "
                f"{MAX_BYTES / (1024 * 1024):.0f} MB limit."
            )
        return upload


class TrainingForm(AegisFormMixin, forms.Form):
    """Configure and launch a real training run (spec §12)."""

    required_fields = {"dataset", "model_type", "test_size", "seed"}

    dataset = forms.ModelChoiceField(
        queryset=Dataset.objects.filter(status=DatasetStatus.READY).order_by("-created_at"),
        label="Training dataset",
    )
    model_type = forms.ChoiceField(choices=ModelType.choices, label="Model type")
    test_size = forms.FloatField(
        min_value=0.05, max_value=0.5, initial=0.2, label="Held-out fraction",
        help_text="Fraction of data reserved for evaluation.",
    )
    seed = forms.IntegerField(initial=42, min_value=0, max_value=2_147_483_647)
    model_name = forms.CharField(max_length=160, required=False, label="Model name (optional)")
    model_version = forms.CharField(max_length=40, required=False, label="Version (optional)")
    changelog = forms.CharField(
        required=False, widget=forms.Textarea(attrs={"rows": 2, "maxlength": 1000})
    )
    auto_activate = forms.BooleanField(
        required=False,
        label="Activate automatically if it passes the evaluation thresholds",
    )

    def clean(self):
        cleaned = super().clean()
        dataset = cleaned.get("dataset")
        model_type = cleaned.get("model_type")
        if dataset and model_type:
            from .constants import MODEL_TYPES_BY_MODALITY

            allowed = MODEL_TYPES_BY_MODALITY.get(dataset.modality, set())
            if model_type not in allowed:
                self.add_error(
                    "model_type",
                    f"{model_type} is not valid for the {dataset.modality} modality. "
                    f"Choose from: {', '.join(sorted(allowed))}.",
                )
        return cleaned
