"""Cyber incident investigation case models."""

from __future__ import annotations

import secrets

from django.conf import settings
from django.db import models


def _generate_case_reference() -> str:
    return f"CASE-{secrets.token_hex(4).upper()}"


class InvestigationCase(models.Model):
    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        INVESTIGATING = "INVESTIGATING", "Investigating"
        RESOLVED = "RESOLVED", "Resolved"
        CLOSED = "CLOSED", "Closed"

    class Priority(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    reference_id = models.CharField(max_length=20, unique=True, editable=False, db_index=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="investigation_cases",
    )
    title = models.CharField(max_length=160)
    description = models.TextField(blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.OPEN, db_index=True
    )
    priority = models.CharField(
        max_length=12, choices=Priority.choices, default=Priority.MEDIUM, db_index=True
    )
    scans = models.ManyToManyField("scanner.Scan", related_name="cases", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at", "-created_at"]

    def __str__(self) -> str:
        return f"{self.reference_id} — {self.title}"

    def save(self, *args, **kwargs):
        if not self.reference_id:
            candidate = _generate_case_reference()
            while InvestigationCase.objects.filter(reference_id=candidate).exists():
                candidate = _generate_case_reference()
            self.reference_id = candidate
        super().save(*args, **kwargs)


class CaseNote(models.Model):
    case = models.ForeignKey(
        InvestigationCase, on_delete=models.CASCADE, related_name="notes"
    )
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name="case_notes",
    )
    content = models.TextField(max_length=4000)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"Note on {self.case.reference_id}"
