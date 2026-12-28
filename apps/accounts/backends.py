"""Email-only authentication while retaining Django's existing User table."""

from django.contrib.auth.backends import ModelBackend
from django.contrib.auth import get_user_model


class EmailBackend(ModelBackend):
    """Authenticate by case-insensitive email without changing user records."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        email = kwargs.get("email", username)
        if not email or not password:
            return None
        User = get_user_model()
        matches = User._default_manager.filter(email__iexact=email.strip())[:2]
        if len(matches) > 1:
            # Legacy databases may contain duplicate email values. Refuse an
            # ambiguous sign-in rather than choosing an account unpredictably.
            return None
        if not matches:
            # Keep Django admin access for existing staff accounts that have
            # not yet added an email address. Regular platform sign-in stays
            # email-only.
            staff_user = super().authenticate(request, username=email, password=password)
            return staff_user if staff_user and staff_user.is_staff else None
        user = matches[0]
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None
