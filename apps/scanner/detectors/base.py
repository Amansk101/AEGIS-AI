"""Shared plumbing for the detection modules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import compact_whitespace, keyword_hits, mask_digits, normalise


@dataclass
class DetectionResult:
    """What a detection module hands back to the service layer."""

    evidence: list[Evidence] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    # ``analyzed=False`` tells the engine to return NEEDS_REVIEW instead of a
    # verdict, which is what happens when input is unusable.
    analyzed: bool = True

    # ------------------------------------------------------------------ #
    def add(self, item: Evidence | None) -> None:
        if item is not None:
            self.evidence.append(item)

    def extend(self, items) -> None:
        for item in items or []:
            self.add(item)

    def add_limitation(self, message: str) -> None:
        if message and message not in self.limitations:
            self.limitations.append(message)


def snippet_around(text: str, keyword: str, radius: int = 60, limit: int = 220) -> str:
    """A digit-masked excerpt around the first real occurrence of ``keyword``.

    Positions are located in the *original* text so the excerpt shown to the
    user matches what they submitted.
    """
    if not text or not keyword:
        return ""
    match = re.search(re.escape(keyword), text, re.IGNORECASE)
    if not match:
        return ""
    start = max(0, match.start() - radius)
    end = min(len(text), match.end() + radius)
    excerpt = compact_whitespace(text[start:end])
    if start > 0:
        excerpt = "…" + excerpt
    if end < len(text):
        excerpt = excerpt + "…"
    return mask_digits(excerpt)[:limit]


def correlated_terms(
    text: str,
    primary: tuple[str, ...] | list[str],
    secondary: tuple[str, ...] | list[str] | None = None,
    *,
    window: int = 90,
) -> tuple[bool, str, str]:
    """Require a *topic* term and a *context* term to appear near each other.

    Returns ``(matched, primary_keyword, snippet)``. This is the mechanism that
    stops a single common keyword from being enough on its own.
    """
    if not text:
        return False, "", ""

    primary_hits = keyword_hits(text, list(primary))
    if not primary_hits:
        return False, "", ""

    if not secondary:
        keyword = primary_hits[0][0]
        return True, keyword, snippet_around(text, keyword)

    secondary_hits = keyword_hits(text, list(secondary))
    if not secondary_hits:
        return False, "", ""

    best: tuple[int, str] | None = None
    for keyword, start, _ in primary_hits:
        for _, other_start, _ in secondary_hits:
            distance = abs(start - other_start)
            if distance <= window and (best is None or distance < best[0]):
                best = (distance, keyword)

    if best is None:
        return False, "", ""
    return True, best[1], snippet_around(text, best[1])


def contains_any(text: str, keywords) -> str:
    """Return the first matching keyword, or an empty string."""
    haystack = normalise(text)
    for keyword in keywords:
        needle = normalise(keyword)
        if needle and needle in haystack:
            return keyword
    return ""


def caps_ratio(text: str) -> float:
    letters = [char for char in text or "" if char.isalpha()]
    if len(letters) < 20:
        return 0.0
    upper = sum(1 for char in letters if char.isupper())
    return upper / len(letters)


def punctuation_bursts(text: str) -> int:
    return len(re.findall(r"[!?]{2,}", text or ""))
