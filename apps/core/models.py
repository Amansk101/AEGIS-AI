"""Models for the public site.

The contact form stores messages in the database so that enquiries are never
silently lost when SMTP is not configured.
"""

from __future__ import annotations

from django.db import models


class ContactMessage(models.Model):
    class Category(models.TextChoices):
        GENERAL = "GENERAL", "General enquiry"
        TECHNICAL = "TECHNICAL", "Technical support"
        SECURITY = "SECURITY", "Security disclosure"
        PARTNERSHIP = "PARTNERSHIP", "Partnership"
        PRIVACY = "PRIVACY", "Privacy request"

    name = models.CharField(max_length=120)
    email = models.EmailField()
    category = models.CharField(max_length=16, choices=Category.choices, default=Category.GENERAL)
    subject = models.CharField(max_length=180)
    message = models.TextField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    is_handled = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Contact message"
        verbose_name_plural = "Contact messages"

    def __str__(self) -> str:
        return f"{self.subject} — {self.email}"
