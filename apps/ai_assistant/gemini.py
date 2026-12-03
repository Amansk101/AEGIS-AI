"""A small, dependency-free Google Gemini client.

AEGIS AI deliberately avoids a hard SDK dependency: if ``GEMINI_API_KEY`` is not
set, the assistant reports itself as unavailable instead of pretending to work.
Only the REST endpoint is used, and every failure is returned as a structured
result rather than raising into the request cycle.

The assistant is *explanation only*: it is given the deterministic evidence the
risk engine already produced and is never allowed to invent new indicators.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from django.conf import settings

logger = logging.getLogger("aegis.assistant")

API_ROOT = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_OUTPUT_TOKENS = 1100
MAX_RETRIES = 2
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}

# Gemini safety thresholds. AEGIS AI analyses scam content, so only the most
# harmful categories are blocked outright; everything else is allowed with the
# platform's own guardrails layered on top.
SAFETY_SETTINGS = [
    {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_ONLY_HIGH"},
    {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_ONLY_HIGH"},
    {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_ONLY_HIGH"},
    {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_ONLY_HIGH"},
]


@dataclass
class GeminiReply:
    """Outcome of one generation request."""

    text: str = ""
    model: str = ""
    latency_ms: int = 0
    error: str = ""
    blocked: bool = False

    @property
    def ok(self) -> bool:
        return bool(self.text.strip()) and not self.error and not self.blocked


def is_configured() -> bool:
    return bool(getattr(settings, "GEMINI_API_KEY", ""))


def _build_payload(system_prompt: str, turns: list[tuple[str, str]]) -> dict:
    contents = []
    for role, text in turns:
        gemini_role = "model" if role in {"assistant", "model"} else "user"
        if not text.strip():
            continue
        contents.append({"role": gemini_role, "parts": [{"text": text}]})

    payload: dict = {
        "contents": contents,
        "generationConfig": {
            "temperature": 0.25,
            "topP": 0.9,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
        },
        "safetySettings": SAFETY_SETTINGS,
    }
    if system_prompt.strip():
        payload["systemInstruction"] = {"parts": [{"text": system_prompt.strip()}]}
    return payload


def _extract_text(body: dict) -> tuple[str, bool]:
    """Return ``(text, blocked)`` from a Gemini response envelope."""
    if not isinstance(body, dict):
        return "", False
    feedback = body.get("promptFeedback") or {}
    if isinstance(feedback, dict) and feedback.get("blockReason"):
        return "", True

    candidates = body.get("candidates") or []
    if not isinstance(candidates, list) or not candidates:
        return "", False

    candidate = candidates[0] if isinstance(candidates[0], dict) else {}
    if candidate.get("finishReason") in {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST"}:
        return "", True

    content = candidate.get("content") or {}
    parts = content.get("parts") if isinstance(content, dict) else []
    if not isinstance(parts, list):
        return "", False
    chunks = [part.get("text", "") for part in parts if isinstance(part, dict)]
    return "\n".join(chunk for chunk in chunks if chunk).strip(), False


def generate(
    system_prompt: str,
    turns: list[tuple[str, str]],
    *,
    timeout: float | None = None,
    max_retries: int = MAX_RETRIES,
) -> GeminiReply:
    """Ask Gemini to explain the supplied conversation. Never raises."""
    model = getattr(settings, "GEMINI_MODEL", "gemini-flash-latest")
    if not is_configured():
        return GeminiReply(error="not_configured", model=model)

    url = f"{API_ROOT}/{model}:generateContent"
    payload = _build_payload(system_prompt, turns)
    encoded_payload = json.dumps(payload).encode("utf-8")
    effective_timeout = timeout or float(getattr(settings, "GEMINI_TIMEOUT_SECONDS", 25.0))

    started = time.monotonic()

    def _elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    body = None
    last_error = ""
    attempts = max(1, int(max_retries) + 1)
    for attempt in range(attempts):
        request = urllib.request.Request(
            url,
            data=encoded_payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": settings.GEMINI_API_KEY,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=effective_timeout) as response:  # noqa: S310
                body = json.loads(response.read().decode("utf-8"))
            last_error = ""
            break
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "ignore")[:300]
            logger.warning("Gemini HTTP %s (attempt %s/%s): %s", exc.code, attempt + 1, attempts, detail)
            last_error = f"provider_error_{exc.code}"
            if exc.code in RETRYABLE_HTTP_CODES and attempt < attempts - 1:
                time.sleep(0.4 * (attempt + 1))
                continue
            return GeminiReply(error=last_error, model=model, latency_ms=_elapsed())
        except Exception as exc:  # network, TLS, timeout, malformed JSON
            logger.warning("Gemini request failed (attempt %s/%s): %s", attempt + 1, attempts, exc)
            last_error = "network_error"
            if attempt < attempts - 1:
                time.sleep(0.3 * (attempt + 1))
                continue
            return GeminiReply(error=last_error, model=model, latency_ms=_elapsed())

    if body is None:
        return GeminiReply(error=last_error or "network_error", model=model, latency_ms=_elapsed())

    text, blocked = _extract_text(body)
    if blocked:
        return GeminiReply(error="blocked", model=model, latency_ms=_elapsed(), blocked=True)
    if not text:
        return GeminiReply(error="empty_response", model=model, latency_ms=_elapsed())
    return GeminiReply(text=text, model=model, latency_ms=_elapsed())
