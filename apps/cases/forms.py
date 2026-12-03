"""Forms for Cyber Case Management."""

from __future__ import annotations

from django import forms

from apps.core.forms import AegisFormMixin
from apps.scanner.models import Scan

from .models import CaseNote, InvestigationCase


class CaseForm(AegisFormMixin, forms.ModelForm):
    class Meta:
        model = InvestigationCase
        fields = ["title", "priority", "status", "description", "scans"]
        widgets = {
            "description": forms.Textarea(
                attrs={"rows": 4, "placeholder": "Summarize the suspected incident, affected channels, and containment steps..."}
            ),
            "scans": forms.SelectMultiple(attrs={"size": 5}),
        }

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        if user is not None:
            qs = Scan.objects.order_by("-created_at")
            if not getattr(user, "is_staff", False):
                qs = qs.filter(user=user)
            self.fields["scans"].queryset = qs


class CaseUpdateForm(AegisFormMixin, forms.ModelForm):
    class Meta:
        model = InvestigationCase
        fields = ["title", "status", "priority", "description", "scans"]
        widgets = {
            "description": forms.Textarea(attrs={"rows": 4}),
            "scans": forms.SelectMultiple(attrs={"size": 5}),
        }

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        if user is not None:
            qs = Scan.objects.order_by("-created_at")
            if not getattr(user, "is_staff", False):
                qs = qs.filter(user=user)
            self.fields["scans"].queryset = qs


class CaseNoteForm(AegisFormMixin, forms.ModelForm):
    class Meta:
        model = CaseNote
        fields = ["content"]
        widgets = {
            "content": forms.Textarea(
                attrs={
                    "rows": 3,
                    "placeholder": "Add investigation findings, actions taken (e.g. bank notified, 1930 ticket filed)...",
                }
            )
        }
