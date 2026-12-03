"""Template context available on every page."""

from django.conf import settings

from apps.core.navigation import MAIN_NAV, USER_NAV, STAFF_NAV

BRAND = {
    "name": "AEGIS AI",
    "full_name": "AEGIS AI – Intelligent Digital Protection Platform",
    "tagline": "DETECT. DEFEND. PROTECT.",
}


def brand_context(request):
    user = getattr(request, "user", None)
    is_staff = bool(user and user.is_authenticated and user.is_staff)
    return {
        "brand": BRAND,
        "main_nav": MAIN_NAV,
        "user_nav": USER_NAV if (user and user.is_authenticated) else [],
        "staff_nav": STAFF_NAV if is_staff else [],
        "gemini_configured": bool(getattr(settings, "GEMINI_API_KEY", "")),
        "current_path": request.path,
    }
