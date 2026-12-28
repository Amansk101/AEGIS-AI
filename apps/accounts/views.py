"""Authentication, profile and account-security views."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils import translation
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST, require_http_methods

from apps.audit.services import AuditAction, log_action
from apps.core.ratelimit import RateLimitExceeded, enforce
from apps.notifications.models import NotificationKind
from apps.notifications.services import notify

from . import services
from .forms import (
    AegisLoginForm,
    DeleteAccountForm,
    ProfileForm,
    RegistrationForm,
    StyledPasswordChangeForm,
    StyledPasswordResetForm,
    StyledSetPasswordForm,
)


@require_http_methods(["GET", "POST"])
def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard:home")

    form = RegistrationForm(request.POST or None)
    if request.method == "POST":
        try:
            enforce(request, "register", "contact_form")
        except RateLimitExceeded:
            messages.error(request, "Too many registration attempts. Please try again later.")
            return render(request, "accounts/register.html", {"form": form}, status=429)

        if form.is_valid():
            services.create_user_account(form, request=request)
            messages.success(
                request,
                "Your AEGIS AI account has been created. Sign in to run your first scan.",
            )
            return redirect("accounts:login")

    return render(request, "accounts/register.html", {"form": form})


class AegisLoginView(auth_views.LoginView):
    template_name = "accounts/login.html"
    authentication_form = AegisLoginForm
    redirect_authenticated_user = True

    def form_valid(self, form):
        log_action(
            AuditAction.LOGIN_SUCCESS,
            actor=form.get_user(),
            request=self.request,
            target_type="User",
            target_id=form.get_user().pk,
            description="Successful sign-in",
        )
        response = super().form_valid(form)
        self.request.session.set_expiry(60 * 60 * 24 * 14 if form.cleaned_data.get("remember_me") else 0)
        return response

    def form_invalid(self, form):
        email_attempted = (self.request.POST.get("email") or "").strip().lower()[:254]
        try:
            enforce(self.request, "login", "login_attempt")
        except RateLimitExceeded:
            log_action(
                AuditAction.RATE_LIMITED,
                request=self.request,
                severity="WARNING",
                target_type="User",
                description="Login rate limit exceeded",
            )
            messages.error(self.request, "Too many sign-in attempts. Please wait before trying again.")
            return render(self.request, self.template_name, {"form": form}, status=429)

        log_action(
            AuditAction.LOGIN_FAILED,
            request=self.request,
            severity="WARNING",
            target_type="User",
            description="Failed sign-in attempt",
            metadata={"email_attempted": email_attempted},
        )
        return super().form_invalid(form)


class AegisLogoutView(auth_views.LogoutView):
    next_page = reverse_lazy("core:landing")
    http_method_names = ["post", "options"]

    def post(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            log_action(
                AuditAction.LOGOUT,
                actor=request.user,
                request=request,
                target_type="User",
                target_id=request.user.pk,
                description="User signed out",
            )
        return super().post(request, *args, **kwargs)


class AegisPasswordChangeView(auth_views.PasswordChangeView):
    template_name = "accounts/password_change.html"
    form_class = StyledPasswordChangeForm
    success_url = reverse_lazy("accounts:security")

    def form_valid(self, form):
        response = super().form_valid(form)
        log_action(
            AuditAction.PASSWORD_CHANGE,
            actor=self.request.user,
            request=self.request,
            severity="NOTICE",
            target_type="User",
            target_id=self.request.user.pk,
            description="Password changed",
        )
        notify(
            self.request.user,
            "Your password was changed",
            "If you did not make this change, reset your password immediately.",
            kind=NotificationKind.WARNING,
            action_url="/accounts/security/",
            action_label="Review account",
            send_email=True,
        )
        messages.success(self.request, "Your password has been updated.")
        return response


class AegisPasswordResetView(auth_views.PasswordResetView):
    template_name = "accounts/password_reset.html"
    email_template_name = "accounts/password_reset_email.html"
    subject_template_name = "accounts/password_reset_subject.txt"
    form_class = StyledPasswordResetForm
    success_url = reverse_lazy("accounts:password_reset_done")

    def form_valid(self, form):
        log_action(
            AuditAction.PASSWORD_RESET_REQUEST,
            request=self.request,
            target_type="User",
            description="Password reset requested",
        )
        return super().form_valid(form)


class AegisPasswordResetDoneView(auth_views.PasswordResetDoneView):
    template_name = "accounts/password_reset_done.html"


class AegisPasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    template_name = "accounts/password_reset_confirm.html"
    form_class = StyledSetPasswordForm
    success_url = reverse_lazy("accounts:password_reset_complete")

    def form_valid(self, form):
        response = super().form_valid(form)
        log_action(
            AuditAction.PASSWORD_RESET_COMPLETE,
            actor=form.user,
            request=self.request,
            severity="NOTICE",
            target_type="User",
            target_id=form.user.pk,
            description="Password reset completed",
        )
        return response


class AegisPasswordResetCompleteView(auth_views.PasswordResetCompleteView):
    template_name = "accounts/password_reset_complete.html"


@login_required
@require_http_methods(["GET", "POST"])
def profile(request):
    instance = services.profile_of(request.user)
    form = ProfileForm(request.POST or None, instance=instance, user=request.user)

    if request.method == "POST" and form.is_valid():
        services.update_user_profile(request.user, form)
        log_action(
            AuditAction.PROFILE_UPDATE,
            request=request,
            target_type="Profile",
            target_id=request.user.pk,
            description="Profile updated",
        )
        lang = (form.cleaned_data.get("preferred_language") or "en").lower()
        translation.activate(lang)
        messages.success(request, "Your profile has been updated.")
        response = redirect("accounts:profile")
        response.set_cookie(settings.LANGUAGE_COOKIE_NAME, lang, samesite="Lax", httponly=False)
        return response

    return render(
        request,
        "accounts/profile.html",
        {
            "form": form,
            "profile": instance,
            "scan_count": request.user.scans.count(),
        },
    )


@login_required
def security(request):
    instance = services.profile_of(request.user)
    return render(
        request,
        "accounts/security.html",
        {
            "profile": instance,
            "recent_audit": request.user.audit_entries.all()[:8],
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def delete_account(request):
    form = DeleteAccountForm(request.POST or None, user=request.user)

    if request.method == "POST" and form.is_valid():
        user = request.user
        services.delete_user_account(user, request=request)
        messages.success(request, "Your account and all associated data have been deleted.")
        return redirect("core:landing")

    return render(
        request,
        "accounts/delete_account.html",
        {
            "form": form,
            "scan_count": request.user.scans.count(),
            "upload_count": request.user.uploaded_files.count(),
        },
    )


@require_POST
def set_language(request):
    """Switch active UI & assistant language across English, Hindi and Marathi."""
    lang = (request.POST.get("language") or "en").strip().lower()
    if lang not in {"en", "hi", "mr"}:
        lang = "en"

    translation.activate(lang)
    if request.user.is_authenticated:
        profile = services.profile_of(request.user)
        if profile.preferred_language != lang:
            profile.preferred_language = lang
            profile.save(update_fields=["preferred_language", "updated_at"])

    next_url = request.POST.get("next") or request.META.get("HTTP_REFERER") or "/"
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        next_url = "/"

    response = redirect(next_url)
    response.set_cookie(settings.LANGUAGE_COOKIE_NAME, lang, max_age=60 * 60 * 24 * 365, samesite="Lax")
    return response
