"""Account lifecycle services (business logic kept out of the views)."""

from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from apps.audit.services import AuditAction, log_action
from apps.notifications.models import NotificationKind
from apps.notifications.services import notify

from .models import Profile, profile_for

logger = logging.getLogger("aegis.accounts")


@transaction.atomic
def create_user_account(form, request=None):
    """Persist a validated registration form and prepare the new account."""
    user = form.save(commit=False)
    user.email = (form.cleaned_data.get("email") or "").strip().lower()
    user.save()

    profile = profile_for(user)
    profile.display_name = (form.cleaned_data.get("display_name") or "").strip() or user.get_username()
    profile.accepted_terms_at = timezone.now()
    profile.save(update_fields=["display_name", "accepted_terms_at", "updated_at"])

    log_action(
        AuditAction.REGISTER,
        actor=user,
        request=request,
        target_type="User",
        target_id=user.pk,
        description="Account created",
    )

    notify(
        user,
        "Welcome to AEGIS AI",
        (
            "Your account is ready. Start with the Scan Centre to analyse a suspicious message, link, "
            "screenshot, UPI request, QR code or voice recording. AEGIS AI will never ask you for an OTP, "
            "UPI PIN or password."
        ),
        kind=NotificationKind.SUCCESS,
        action_url="/scanner/",
        action_label="Open Scan Centre",
    )

    return user


@transaction.atomic
def update_user_profile(user, form):
    profile = form.save(commit=True)
    return profile


@transaction.atomic
def delete_user_account(user, request=None):
    """Delete the account and every artefact that belongs to it."""
    username = user.get_username()

    # Remove private upload blobs explicitly so orphaned files never remain.
    for upload in user.uploaded_files.all():
        try:
            upload.delete()
        except Exception:  # pragma: no cover - best effort
            logger.warning("Could not remove upload %s during account deletion", upload.pk)

    log_action(
        AuditAction.ACCOUNT_DELETE,
        actor=user,
        request=request,
        severity="NOTICE",
        target_type="User",
        target_id=user.pk,
        description=f"Account '{username}' deleted by its owner",
    )

    user.delete()


def profile_of(user) -> Profile:
    return profile_for(user)
