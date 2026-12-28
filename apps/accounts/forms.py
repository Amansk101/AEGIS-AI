"""Authentication and profile forms."""

from __future__ import annotations

from django import forms
from django.contrib.auth import authenticate, get_user_model, password_validation
from django.contrib.auth.forms import PasswordChangeForm, PasswordResetForm, SetPasswordForm

from apps.core.forms import AegisFormMixin

from .models import PreferredLanguage, Profile

User = get_user_model()


class RegistrationForm(AegisFormMixin, forms.Form):
    """Email-first registration with the legacy username kept internal."""

    required_fields = {"full_name", "email", "password1", "password2", "accept_terms"}
    full_name = forms.CharField(max_length=120, label="Full name", widget=forms.TextInput(attrs={"autocomplete": "name"}))
    email = forms.EmailField(label="Email address", max_length=254, widget=forms.EmailInput(attrs={"autocomplete": "email"}))
    password1 = forms.CharField(label="Password", strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password", "data-password-input": "true"}))
    password2 = forms.CharField(label="Confirm password", strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
    accept_terms = forms.BooleanField(label="I accept the Terms and Conditions and Privacy Policy", error_messages={"required": "You must accept the terms to create an account."})

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("An account already exists for this email address.")
        return email

    def clean_password2(self):
        password = self.cleaned_data.get("password2")
        if password and password != self.cleaned_data.get("password1"):
            raise forms.ValidationError("The two password fields did not match.")
        if password:
            password_validation.validate_password(password)
        return password

    def save(self, commit=True):
        import hashlib

        email = self.cleaned_data["email"]
        # Django's built-in User still requires a username. A stable internal
        # value keeps existing accounts, foreign keys and migrations intact.
        username = "aegis_" + hashlib.sha256(email.casefold().encode("utf-8")).hexdigest()[:32]
        user = User(username=username, email=email)
        user.set_password(self.cleaned_data["password1"])
        if commit:
            user.save()
        return user


class AegisLoginForm(AegisFormMixin, forms.Form):
    required_fields = {"email", "password"}
    email = forms.EmailField(label="Email address", widget=forms.EmailInput(attrs={"autofocus": True, "autocomplete": "email"}))
    password = forms.CharField(label="Password", strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "current-password", "data-password-input": "true"}))
    remember_me = forms.BooleanField(label="Remember me", required=False)

    def __init__(self, request=None, *args, **kwargs):
        self.request = request
        self.user_cache = None
        super().__init__(*args, **kwargs)

    def clean(self):
        data = super().clean()
        email, password = data.get("email"), data.get("password")
        if email and password:
            self.user_cache = authenticate(self.request, username=email.strip().lower(), password=password)
            if self.user_cache is None:
                raise forms.ValidationError("Please check your email address and password.")
            self.confirm_login_allowed(self.user_cache)
        return data

    def confirm_login_allowed(self, user):
        if not user.is_active:
            raise forms.ValidationError("This account is inactive.", code="inactive")
        profile = getattr(user, "profile", None)
        if profile is not None and profile.is_suspended:
            raise forms.ValidationError("This account has been suspended. Contact an AEGIS AI administrator if you believe this is a mistake.", code="suspended")

    def get_user(self):
        return self.user_cache


class ProfileForm(AegisFormMixin, forms.ModelForm):
    required_fields = {"display_name", "email"}
    email = forms.EmailField(label="Email address", max_length=254)

    class Meta:
        model = Profile
        fields = ["display_name", "organisation", "preferred_language", "email_notifications", "notify_high_risk"]
        labels = {
            "display_name": "Display name", "organisation": "Organisation (optional)",
            "preferred_language": "Assistant language",
            "email_notifications": "Email me about important account events (requires SMTP configuration)",
            "notify_high_risk": "Notify me when a scan is rated HIGH or CRITICAL",
        }

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop("user")
        super().__init__(*args, **kwargs)
        self.fields["email"].initial = self.user.email
        self.fields["email"].widget.attrs["autocomplete"] = "email"

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if User.objects.filter(email__iexact=email).exclude(pk=self.user.pk).exists():
            raise forms.ValidationError("An account already exists for this email address.")
        return email

    def clean_display_name(self):
        return (self.cleaned_data.get("display_name") or "").strip() or self.user.email or "AEGIS member"

    def save(self, commit=True):
        profile = super().save(commit=commit)
        email = self.cleaned_data["email"]
        if self.user.email != email:
            self.user.email = email
            if commit:
                self.user.save(update_fields=["email"])
        return profile


class StyledPasswordChangeForm(AegisFormMixin, PasswordChangeForm):
    required_fields = {"old_password", "new_password1", "new_password2"}


class DeleteAccountForm(AegisFormMixin, forms.Form):
    required_fields = {"confirm_email", "password"}
    confirm_email = forms.EmailField(label="Type your email address to confirm", max_length=254)
    password = forms.CharField(widget=forms.PasswordInput, label="Current password")

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop("user")
        super().__init__(*args, **kwargs)

    def clean_confirm_email(self):
        value = self.cleaned_data["confirm_email"].strip().lower()
        if value != (self.user.email or "").lower():
            raise forms.ValidationError("The email address you typed does not match your account.")
        return value

    def clean_password(self):
        password = self.cleaned_data["password"]
        if not self.user.check_password(password):
            raise forms.ValidationError("Incorrect password.")
        return password


class StyledPasswordResetForm(AegisFormMixin, PasswordResetForm):
    required_fields = {"email"}
    email = forms.EmailField(label="Email address", max_length=254, widget=forms.EmailInput(attrs={"autocomplete": "email"}))


class StyledSetPasswordForm(AegisFormMixin, SetPasswordForm):
    required_fields = {"new_password1", "new_password2"}


LANGUAGE_CHOICES = PreferredLanguage.choices
