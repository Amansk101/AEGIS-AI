"""Tracks last activity and blocks suspended accounts from protected pages."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.core.cache import cache
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone, translation

ACTIVITY_THROTTLE_SECONDS = 300


class UserActivityMiddleware:
    """Updates ``Profile.last_seen_at`` and honours user language preference."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            profile = getattr(user, "profile", None)
            if profile is not None and profile.is_suspended:
                logout(request)
                messages.error(
                    request,
                    "Your account has been suspended. Contact an AEGIS AI administrator if you "
                    "believe this is a mistake.",
                )
                return redirect(reverse("accounts:login"))

            # Activate profile language if no explicit language cookie is set.
            if profile is not None and settings.LANGUAGE_COOKIE_NAME not in request.COOKIES:
                lang = (profile.preferred_language or "en").lower()
                if lang in {"en", "hi", "mr"}:
                    translation.activate(lang)
                    request.LANGUAGE_CODE = lang

            cache_key = f"aegis:seen:{user.pk}"
            if not cache.get(cache_key):
                cache.set(cache_key, 1, ACTIVITY_THROTTLE_SECONDS)
                try:
                    from apps.accounts.models import Profile

                    Profile.objects.filter(pk=user.pk).update(last_seen_at=timezone.now())
                except Exception:  # pragma: no cover - never block a request
                    pass

        return self.get_response(request)
