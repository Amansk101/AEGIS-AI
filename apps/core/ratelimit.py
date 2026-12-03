"""Cache-backed rate limiting used by scanner, assistant and contact endpoints.

Deliberately dependency-free: it works with LocMemCache in development and with
any shared cache (Redis/Memcached) in production once configured.
"""

from __future__ import annotations

import hashlib
import re
import time

from django.conf import settings
from django.core.cache import cache

_RULE_RE = re.compile(r"^(?P<count>\d+)\s*/\s*(?P<window>\d+)(?P<unit>[smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: int, limit: int, window: int):
        self.retry_after = max(1, int(retry_after))
        self.limit = limit
        self.window = window
        super().__init__(f"Rate limit exceeded: {limit} per {window}s")


def parse_rule(rule: str, default: str = "30/15m") -> tuple[int, int]:
    """Parse ``"30/15m"`` into ``(limit, window_seconds)``."""
    for candidate in (rule, default):
        match = _RULE_RE.match((candidate or "").strip())
        if match:
            count = int(match.group("count"))
            window = int(match.group("window")) * _UNIT_SECONDS[match.group("unit")]
            return max(1, count), max(1, window)
    return 30, 900


def client_identifier(request) -> str:
    """Identify the caller by user id when authenticated, else by IP."""
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated:
        return f"user:{user.pk}"
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    ip = forwarded.split(",")[0].strip() if forwarded else request.META.get("REMOTE_ADDR", "unknown")
    return f"ip:{ip}"


def hit(scope: str, identifier: str, rule: str) -> tuple[bool, int]:
    """Register one attempt. Returns ``(allowed, retry_after_seconds)``."""
    limit, window = parse_rule(rule)
    bucket = int(time.time() // window)
    raw_key = f"rl:{scope}:{identifier}:{bucket}"
    cache_key = "rl:" + hashlib.sha256(raw_key.encode()).hexdigest()[:40]

    try:
        current = cache.get(cache_key)
        if current is None:
            cache.set(cache_key, 1, timeout=window)
            return True, 0
        if isinstance(current, int) and current >= limit:
            elapsed = int(time.time()) % window
            return False, max(1, window - elapsed)
        cache.incr(cache_key)
        return True, 0
    except ValueError:
        # Cache backend does not support incr on this value; reset the bucket.
        cache.set(cache_key, 1, timeout=window)
        return True, 0
    except Exception:  # pragma: no cover - cache outage must not break the app
        return True, 0


def enforce(request, scope: str, rule_name: str | None = None) -> None:
    """Raise :class:`RateLimitExceeded` when the caller exhausted the quota."""
    rules = getattr(settings, "RATE_LIMITS", {}) or {}
    rule = rules.get(rule_name or scope, "30/15m")
    allowed, retry_after = hit(scope, client_identifier(request), rule)
    if not allowed:
        _, window = parse_rule(rule)
        raise RateLimitExceeded(retry_after, parse_rule(rule)[0], window)
