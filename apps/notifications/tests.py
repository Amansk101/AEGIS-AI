"""Tests for in-app notifications: listing, read state and ownership."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from .models import Notification, NotificationKind
from .services import notify

User = get_user_model()


def make_user(username: str):
    return User.objects.create_user(username=username, password="AegisStr0ng!Pass")


class NotificationServiceTests(TestCase):
    def test_notify_creates_read_false_notification(self):
        user = make_user("notified")
        notification = notify(user, "Title", "Body", kind=NotificationKind.WARNING)
        self.assertFalse(notification.is_read)
        self.assertEqual(notification.badge_class, "warning")

    def test_mark_read_is_idempotent(self):
        user = make_user("reader")
        notification = notify(user, "Title")
        self.assertTrue(notification.mark_read())
        self.assertTrue(notification.is_read)
        self.assertIsNotNone(notification.read_at)
        self.assertFalse(notification.mark_read())


class NotificationViewTests(TestCase):
    def setUp(self):
        self.user = make_user("owner")
        self.other = make_user("intruder")
        self.notification = notify(self.user, "Scan complete", action_url="/scanner/")

    def test_login_required(self):
        self.assertEqual(self.client.get(reverse("notifications:list")).status_code, 302)

    def test_list_shows_only_own_notifications(self):
        notify(self.other, "Someone else's alert")
        self.client.force_login(self.user)
        response = self.client.get(reverse("notifications:list"))
        self.assertEqual(response.status_code, 200)
        titles = [n.title for n in response.context["page_obj"]]
        self.assertEqual(titles, ["Scan complete"])
        self.assertEqual(response.context["unread_total"], 1)

    def test_unread_filter(self):
        notify(self.user, "Second alert", kind=NotificationKind.INFO)
        self.notification.mark_read()
        self.client.force_login(self.user)
        response = self.client.get(reverse("notifications:list"), {"filter": "unread"})
        titles = [n.title for n in response.context["page_obj"]]
        self.assertEqual(titles, ["Second alert"])

    def test_mark_read_redirects_to_action_url(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("notifications:mark_read", kwargs={"pk": self.notification.pk})
        )
        self.assertRedirects(response, "/scanner/", fetch_redirect_response=False)
        self.notification.refresh_from_db()
        self.assertTrue(self.notification.is_read)

    def test_mark_read_requires_post(self):
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("notifications:mark_read", kwargs={"pk": self.notification.pk})
        )
        self.assertEqual(response.status_code, 405)

    def test_mark_all_read(self):
        notify(self.user, "Another")
        self.client.force_login(self.user)
        response = self.client.post(reverse("notifications:mark_all_read"))
        self.assertRedirects(response, reverse("notifications:list"))
        self.assertEqual(Notification.objects.filter(user=self.user, is_read=False).count(), 0)

    def test_clear_all_removes_only_read_notifications(self):
        second = notify(self.user, "Unread alert")
        self.notification.mark_read()
        self.client.force_login(self.user)
        response = self.client.post(reverse("notifications:clear_all"))
        self.assertRedirects(response, reverse("notifications:list"))
        remaining = list(Notification.objects.filter(user=self.user))
        self.assertEqual(remaining, [second])

    def test_cannot_mark_another_users_notification(self):
        other_notification = notify(self.other, "Private")
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("notifications:mark_read", kwargs={"pk": other_notification.pk})
        )
        self.assertEqual(response.status_code, 404)
        other_notification.refresh_from_db()
        self.assertFalse(other_notification.is_read)
