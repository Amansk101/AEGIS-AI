"""Authentication and profile forms."""

from __future__ import annotations

from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import (
    AuthenticationForm,
    PasswordChangeForm,
    PasswordResetForm,
    SetPasswordForm,
    UserCreationForm,
)

from apps.core.forms import AegisFormMixin

from .models import PreferredLanguage, Profile

User = get_user_model()


class RegistrationForm(AegisFormMixin, UserCreationForm):
    """Account creation. Collects the minimum data needed to operate the platform."""

    required_fields = {"username", "password1", "password2", "accept_terms"}

    email = forms.EmailField(
        required=False,
        help_text="Optional. Used only for account recovery and, if you enable it, scan notifications.",
    )
    display_name = forms.CharField(max_length=120, required=False, label="Display name")
    accept_terms = forms.BooleanField(
        label="I accept the Terms and Conditions and the Privacy Policy",
        error_messages={"required": "You must accept the terms to create an account."},
    )

    class Meta(UserCreationForm.Meta):
        model = User
        fields = ("username", "email")
        help_texts = {
            "username": "Letters, digits and @/./+/-/_ only. This is how you will sign in.",
        }

    def clean_username(self):
        username = (self.cleaned_data.get("username") or "").strip()
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError("That username is already taken.")
        return username

    def clean_email(self):
        email = (self.cleaned_data.get("email") or "").strip().lower()
        if email and User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account already exists for this e-mail address.")
        return email

    def clean_password2(self):
        password1 = self.cleaned_data.get("password1")
        password2 = self.cleaned_data.get("password2")
        if password1 and password2 and password1 != password2:
            raise forms.ValidationError("The two password fields did not match.")
        return password2


class AegisLoginForm(AegisFormMixin, AuthenticationForm):
    """Login form that refuses suspended accounts with a generic message."""

    required_fields = {"username", "password"}

    username = forms.CharField(
        widget=forms.TextInput(attrs={"autofocus": True, "autocomplete": "username"}),
        label="Username",
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
        strip=False,
        label="Password",
    )

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        profile = getattr(user, "profile", None)
        if profile is not None and profile.is_suspended:
            raise forms.ValidationError(
                "This account has been suspended. Contact an AEGIS AI administrator if you believe "
                "this is a mistake.",
                code="suspended",
            )


class ProfileForm(AegisFormMixin, forms.ModelForm):
    """Profile and notification preferences."""

    required_fields = {"display_name"}

    email = forms.EmailField(required=False, label="E-mail address")

    class Meta:
        model = Profile
        fields = ["display_name", "organisation", "preferred_language", "email_notifications", "notify_high_risk"]
        labels = {
            "display_name": "Display name",
            "organisation": "Organisation (optional)",
            "preferred_language": "Assistant language",
            "email_notifications": "E-mail me about important account events (requires SMTP configuration)",
            "notify_high_risk": "Notify me when a scan is rated HIGH or CRITICAL",
        }

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop("user")
        super().__init__(*args, **kwargs)
        self.fields["email"].initial = self.user.email
        self.fields["email"].widget.attrs["autocomplete"] = "email"

    def clean_display_name(self):
        return (self.cleaned_data.get("display_name") or "").strip() or self.user.get_username()

    def save(self, commit=True):
        profile = super().save(commit=commit)
        email = (self.cleaned_data.get("email") or "").strip().lower()
        if self.user.email != email:
            self.user.email = email
            self.user.save(update_fields=["email"])
        return profile


class StyledPasswordChangeForm(AegisFormMixin, PasswordChangeForm):
    required_fields = {"old_password", "new_password1", "new_password2"}


class DeleteAccountForm(AegisFormMixin, forms.Form):
    """Requires typing the username and the password before deleting an account."""

    required_fields = {"confirm_username", "password"}

    confirm_username = forms.CharField(label="Type your username to confirm", max_length=150)
    password = forms.CharField(widget=forms.PasswordInput, label="Current password")

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop("user")
        super().__init__(*args, **kwargs)

    def clean_confirm_username(self):
        value = (self.cleaned_data.get("confirm_username") or "").strip()
        if value != self.user.get_username():
            raise forms.ValidationError("The username you typed does not match your account.")
        return value

    def clean_password(self):
        password = self.cleaned_data.get("password")
        if not self.user.check_password(password):
            raise forms.ValidationError("Incorrect password.")
        return password


class StyledPasswordResetForm(AegisFormMixin, PasswordResetForm):
    """Password reset request. Never reveals whether an address is registered."""

    required_fields = {"email"}

    email = forms.EmailField(
        label="E-mail address",
        max_length=254,
        widget=forms.EmailInput(attrs={"autocomplete": "email"}),
    )


class StyledSetPasswordForm(AegisFormMixin, SetPasswordForm):
    required_fields = {"new_password1", "new_password2"}


LANGUAGE_CHOICES = PreferredLanguage.choices
