"""AI assistant conversation models."""

from __future__ import annotations

from django.conf import settings
from django.db import models


class ChatRole(models.TextChoices):
    USER = "USER", "User"
    ASSISTANT = "ASSISTANT", "Assistant"
    SYSTEM = "SYSTEM", "System"


class ChatSession(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="chat_sessions"
    )
    title = models.CharField(max_length=160, blank=True)
    language = models.CharField(max_length=8, default="en")
    # Optional link so the assistant can explain a specific AEGIS AI report.
    scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="chat_sessions",
    )
    is_archived = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [models.Index(fields=["user", "-updated_at"], name="chat_session_user_idx")]

    def __str__(self) -> str:
        return self.title or f"Conversation #{self.pk}"

    @property
    def display_title(self) -> str:
        return self.title or f"Conversation #{self.pk}"

    @property
    def message_count(self) -> int:
        return self.messages.count()

    def recent_messages(self, limit: int = 20):
        return list(self.messages.order_by("-created_at")[:limit])[::-1]


class ChatMessage(models.Model):
    session = models.ForeignKey(ChatSession, on_delete=models.CASCADE, related_name="messages")
    role = models.CharField(max_length=10, choices=ChatRole.choices)
    content = models.TextField()
    model_name = models.CharField(max_length=60, blank=True)
    is_error = models.BooleanField(default=False)
    safety_note = models.CharField(max_length=300, blank=True)
    latency_ms = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [models.Index(fields=["session", "created_at"], name="chat_message_session_idx")]

    def __str__(self) -> str:
        return f"{self.role}: {self.content[:40]}"

    @property
    def is_user(self) -> bool:
        return self.role == ChatRole.USER
