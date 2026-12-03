"""Forms for the public site."""

from __future__ import annotations

from django import forms

from .models import ContactMessage


class AegisFormMixin:
    """Applies the AEGIS AI field styling without repeating widget config."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            widget = field.widget
            if isinstance(widget, (forms.CheckboxInput, forms.RadioSelect, forms.CheckboxSelectMultiple)):
                widget.attrs.setdefault("class", "form-check-input")
                continue
            css = "form-select" if isinstance(widget, forms.Select) else "form-control"
            widget.attrs.setdefault("class", css)
            if name in getattr(self, "required_fields", set()):
                widget.attrs["required"] = True
            if field.help_text:
                widget.attrs.setdefault("aria-describedby", f"id_{name}_help")


class ContactForm(AegisFormMixin, forms.ModelForm):
    required_fields = {"name", "email", "subject", "message"}

    class Meta:
        model = ContactMessage
        fields = ["name", "email", "category", "subject", "message"]
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "Your name", "autocomplete": "name"}),
            "email": forms.EmailInput(attrs={"placeholder": "you@example.com", "autocomplete": "email"}),
            "subject": forms.TextInput(attrs={"placeholder": "How can AEGIS AI help?"}),
            "message": forms.Textarea(
                attrs={
                    "rows": 6,
                    "maxlength": 4000,
                    "placeholder": (
                        "Please do not include OTPs, PINs, passwords, card numbers or other "
                        "secrets in this message."
                    ),
                }
            ),
        }
        labels = {"category": "What is this about?"}

    def clean_message(self):
        value = (self.cleaned_data["message"] or "").strip()
        if len(value) < 20:
            raise forms.ValidationError("Please describe your enquiry in at least 20 characters.")
        return value
