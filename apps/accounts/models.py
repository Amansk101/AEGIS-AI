"""Account models.

AEGIS AI deliberately collects the minimum personal data required to operate:
a username, an optional e-mail address and optional display preferences.
No OTPs, PINs, card numbers or bank credentials are ever stored.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.utils import timezone


class PreferredLanguage(models.TextChoices):
    ENGLISH = "en", "English"
    HINDI = "hi", "हिन्दी (Hindi)"
    MARATHI = "mr", "मराठी (Marathi)"


class Profile(models.Model):
    """Extends the built-in ``auth.User`` without replacing it."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="profile",
        primary_key=True,
    )
    display_name = models.CharField(max_length=120, blank=True)
    organisation = models.CharField(max_length=160, blank=True)
    preferred_language = models.CharField(
        max_length=8, choices=PreferredLanguage.choices, default=PreferredLanguage.ENGLISH
    )
    accepted_terms_at = models.DateTimeField(null=True, blank=True)

    # Moderation state (managed by administrators only).
    is_suspended = models.BooleanField(default=False)
    suspended_reason = models.CharField(max_length=280, blank=True)
    suspended_at = models.DateTimeField(null=True, blank=True)

    # Notification preferences.
    email_notifications = models.BooleanField(
        default=False, help_text="Only used when SMTP is configured."
    )
    notify_high_risk = models.BooleanField(default=True)

    last_seen_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "User profile"
        verbose_name_plural = "User profiles"
        indexes = [
            models.Index(fields=["is_suspended"], name="profile_suspended_idx"),
        ]

    def __str__(self) -> str:
        return f"Profile<{self.user.get_username()}>"

    # ------------------------------------------------------------------ #
    @property
    def display(self) -> str:
        return self.display_name or self.user.email or "AEGIS member"

    @property
    def is_administrator(self) -> bool:
        return bool(self.user.is_staff)

    def suspend(self, reason: str = "") -> None:
        self.is_suspended = True
        self.suspended_reason = reason[:280]
        self.suspended_at = timezone.now()
        self.save(update_fields=["is_suspended", "suspended_reason", "suspended_at", "updated_at"])

    def reactivate(self) -> None:
        self.is_suspended = False
        self.suspended_reason = ""
        self.suspended_at = None
        self.save(update_fields=["is_suspended", "suspended_reason", "suspended_at", "updated_at"])


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def ensure_profile(sender, instance, created, **kwargs):  # pragma: no cover - signal glue
    if created:
        Profile.objects.get_or_create(user=instance)


def profile_for(user) -> Profile:
    """Return the profile for ``user``, creating it lazily if missing."""
    profile, _ = Profile.objects.get_or_create(user=user)
    return profile
