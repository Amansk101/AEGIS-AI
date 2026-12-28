"""Tests for registration, authentication, profile and account lifecycle."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.audit.models import AuditAction, AuditLog
from apps.notifications.models import Notification

from .models import Profile

User = get_user_model()

STRONG_PASSWORD = "AegisStr0ng!Pass"
NEW_PASSWORD = "AegisNew!Pass99"


def register_payload(email: str = "newuser@example.com", **overrides):
    payload = {
        "email": email,
        "full_name": "New User",
        "password1": STRONG_PASSWORD,
        "password2": STRONG_PASSWORD,
        "accept_terms": "on",
    }
    payload.update(overrides)
    return payload


class RegistrationTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_get_renders(self):
        response = self.client.get(reverse("accounts:register"))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'name="username"')

    def test_register_creates_account_profile_notification_and_audit(self):
        response = self.client.post(reverse("accounts:register"), register_payload())
        self.assertRedirects(response, reverse("accounts:login"))

        user = User.objects.get(email="newuser@example.com")
        self.assertEqual(user.email, "newuser@example.com")
        profile = Profile.objects.get(user=user)
        self.assertEqual(profile.display_name, "New User")
        self.assertIsNotNone(profile.accepted_terms_at)
        self.assertTrue(Notification.objects.filter(user=user).exists())
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.REGISTER).exists())

    def test_register_requires_terms_acceptance(self):
        payload = register_payload()
        payload.pop("accept_terms")
        response = self.client.post(reverse("accounts:register"), payload)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(email="newuser@example.com").exists())

    def test_duplicate_email_is_rejected(self):
        User.objects.create_user(username="legacyuser", email="newuser@example.com", password=STRONG_PASSWORD)
        response = self.client.post(reverse("accounts:register"), register_payload())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.filter(email="newuser@example.com").count(), 1)

    def test_authenticated_user_is_redirected_away(self):
        user = User.objects.create_user(username="existing", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.get(reverse("accounts:register"))
        self.assertRedirects(response, reverse("dashboard:home"))


class LoginTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user(username="signin", email="signin@example.com", password=STRONG_PASSWORD)

    def test_login_form_has_email_and_no_username_field(self):
        response = self.client.get(reverse("accounts:login"))
        self.assertContains(response, 'name="email"')
        self.assertNotContains(response, 'name="username"')

    def test_successful_login_redirects_and_audits(self):
        response = self.client.post(
            reverse("accounts:login"), {"email": "SIGNIN@example.com", "password": STRONG_PASSWORD}
        )
        self.assertRedirects(response, reverse("dashboard:home"))
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.LOGIN_SUCCESS).exists())

    def test_failed_login_records_audit_entry(self):
        response = self.client.post(
            reverse("accounts:login"), {"email": "signin@example.com", "password": "wrong-password"}
        )
        self.assertEqual(response.status_code, 200)
        entry = AuditLog.objects.filter(action=AuditAction.LOGIN_FAILED).first()
        self.assertIsNotNone(entry)
        self.assertEqual(entry.metadata.get("email_attempted"), "signin@example.com")

    def test_suspended_account_cannot_sign_in(self):
        profile = Profile.objects.get(user=self.user)
        profile.suspend("Terms violation")
        response = self.client.post(
            reverse("accounts:login"), {"email": "signin@example.com", "password": STRONG_PASSWORD}
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request.user.is_authenticated)


@override_settings(RATE_LIMITS={"login_attempt": "1/1h"})
class LoginRateLimitTests(TestCase):
    def test_repeated_failures_are_throttled(self):
        cache.clear()
        User.objects.create_user(username="signin", email="signin@example.com", password=STRONG_PASSWORD)
        first = self.client.post(
            reverse("accounts:login"), {"email": "signin@example.com", "password": "nope"}
        )
        self.assertEqual(first.status_code, 200)

        second = self.client.post(
            reverse("accounts:login"), {"email": "signin@example.com", "password": "nope"}
        )
        self.assertEqual(second.status_code, 429)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.RATE_LIMITED).exists())


class LogoutTests(TestCase):
    def test_logout_records_audit_entry(self):
        user = User.objects.create_user(username="signout", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.post(reverse("accounts:logout"))
        self.assertRedirects(response, reverse("core:landing"))
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.LOGOUT).exists())


class ProfileViewTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="profiled", password=STRONG_PASSWORD)

    def test_login_required(self):
        response = self.client.get(reverse("accounts:profile"))
        self.assertEqual(response.status_code, 302)

    def test_renders(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse("accounts:profile")).status_code, 200)

    def test_update_changes_display_name_email_and_audits(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("accounts:profile"),
            {
                "display_name": "Changed Name",
                "organisation": "AEGIS",
                "preferred_language": "hi",
                "email": "changed@example.com",
            },
        )
        self.assertRedirects(response, reverse("accounts:profile"))
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "changed@example.com")
        profile = Profile.objects.get(user=self.user)
        self.assertEqual(profile.display_name, "Changed Name")
        self.assertEqual(profile.preferred_language, "hi")
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.PROFILE_UPDATE).exists())


class PasswordChangeTests(TestCase):
    def test_change_updates_password_and_notifies(self):
        user = User.objects.create_user(username="changer", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.post(
            reverse("accounts:password_change"),
            {
                "old_password": STRONG_PASSWORD,
                "new_password1": NEW_PASSWORD,
                "new_password2": NEW_PASSWORD,
            },
        )
        self.assertRedirects(response, reverse("accounts:security"))
        user.refresh_from_db()
        self.assertTrue(user.check_password(NEW_PASSWORD))
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.PASSWORD_CHANGE).exists()
        )
        self.assertTrue(Notification.objects.filter(user=user).exists())


class DeleteAccountTests(TestCase):
    def test_wrong_password_is_rejected(self):
        user = User.objects.create_user(username="deleter", email="deleter@example.com", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.post(
            reverse("accounts:delete_account"),
            {"confirm_email": "deleter@example.com", "password": "wrong"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(User.objects.filter(username="deleter").exists())

    def test_wrong_username_is_rejected(self):
        user = User.objects.create_user(username="deleter", email="deleter@example.com", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.post(
            reverse("accounts:delete_account"),
            {"confirm_email": "someoneelse@example.com", "password": STRONG_PASSWORD},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(User.objects.filter(username="deleter").exists())

    def test_correct_confirmation_deletes_account(self):
        user = User.objects.create_user(username="deleter", email="deleter@example.com", password=STRONG_PASSWORD)
        self.client.force_login(user)
        response = self.client.post(
            reverse("accounts:delete_account"),
            {"confirm_email": "deleter@example.com", "password": STRONG_PASSWORD},
        )
        self.assertRedirects(response, reverse("core:landing"))
        self.assertFalse(User.objects.filter(username="deleter").exists())
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.ACCOUNT_DELETE).exists())


class MultilingualTests(TestCase):
    def test_language_switch_updates_cookie_profile_and_renders_hindi_and_marathi(self):
        user = User.objects.create_user(username="polyglot", password=STRONG_PASSWORD)
        self.client.force_login(user)

        resp_hi = self.client.post(
            reverse("accounts:set_language"),
            {"language": "hi", "next": reverse("dashboard:home")},
            follow=True,
        )
        self.assertEqual(resp_hi.status_code, 200)
        user.profile.refresh_from_db()
        self.assertEqual(user.profile.preferred_language, "hi")
        self.assertContains(resp_hi, "डैशबोर्ड")

        resp_mr = self.client.post(
            reverse("accounts:set_language"),
            {"language": "mr", "next": reverse("dashboard:home")},
            follow=True,
        )
        self.assertEqual(resp_mr.status_code, 200)
        user.profile.refresh_from_db()
        self.assertEqual(user.profile.preferred_language, "mr")
        self.assertContains(resp_mr, "डॅशबोर्ड")
