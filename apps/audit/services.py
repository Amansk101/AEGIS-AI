"""Audit logging helpers. Failures here must never break a user request."""

from __future__ import annotations

import logging

from .models import AuditAction, AuditLog, AuditSeverity

logger = logging.getLogger("aegis.audit")

SENSITIVE_KEYS = {"password", "otp", "pin", "token", "secret", "cvv", "card", "api_key"}


def _client_ip(request) -> str | None:
    if request is None:
        return None
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip() or None
    return request.META.get("REMOTE_ADDR") or None


def _sanitise(metadata: dict | None) -> dict:
    """Drop obviously sensitive keys and coerce values to JSON-safe primitives."""
    if not metadata:
        return {}
    clean: dict = {}
    for key, value in metadata.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in SENSITIVE_KEYS):
            clean[key] = "[redacted]"
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            clean[key] = value[:300] if isinstance(value, str) else value
        elif isinstance(value, (list, tuple)):
            clean[key] = [str(item)[:120] for item in list(value)[:10]]
        elif isinstance(value, dict):
            clean[key] = {str(k)[:40]: str(v)[:120] for k, v in list(value.items())[:10]}
        else:
            clean[key] = str(value)[:200]
    return clean


def log_action(
    action: str,
    *,
    actor=None,
    request=None,
    severity: str = AuditSeverity.INFO,
    target_type: str = "",
    target_id: str = "",
    description: str = "",
    metadata: dict | None = None,
) -> AuditLog | None:
    """Persist an audit entry. Returns ``None`` when logging fails."""
    if actor is None and request is not None:
        candidate = getattr(request, "user", None)
        if candidate is not None and candidate.is_authenticated:
            actor = candidate
    try:
        return AuditLog.objects.create(
            actor=actor,
            actor_label=(actor.get_username() if actor else "anonymous"),
            action=action,
            severity=severity,
            target_type=target_type[:64],
            target_id=str(target_id)[:64],
            description=description[:400],
            metadata=_sanitise(metadata),
            ip_address=_client_ip(request),
            user_agent=(request.META.get("HTTP_USER_AGENT", "")[:300] if request else ""),
            request_id=getattr(request, "request_id", "") if request else "",
        )
    except Exception:  # pragma: no cover - logging must never break the flow
        logger.exception("Failed to write audit log for action %s", action)
        return None


__all__ = ["log_action", "AuditAction", "AuditSeverity"]
