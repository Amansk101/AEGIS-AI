"""Small, dependency-free text utilities shared by the detection modules."""

from __future__ import annotations

import re
import unicodedata

# Matches http(s) URLs, www.* hosts and bare domains with a plausible TLD.
URL_RE = re.compile(
    r"""(?ix)
    \b
    (?:
        https?://[^\s<>"'()\[\]{},;]+
      | www\.[^\s<>"'()\[\]{},;]+
      | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+
        (?:com|net|org|info|biz|in|co|io|me|xyz|top|site|online|shop|live|link|click|ru|cn|tk|ml|ga|cf|gq|app|dev|pay|bank|support|help|in|us|uk|de|fr|br|np|pk|bd|lk|ae|sg|my|id|ph|th|vn|za|ng|ke)
        (?:/[^\s<>"'()\[\]{},;]*)?
    )
    """
)

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PHONE_RE = re.compile(r"(?:\+?\d[\d\s-]{7,14}\d)")
UPI_ID_RE = re.compile(r"\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z][a-zA-Z0-9.\-_]{1,64}\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")

_MULTISPACE_RE = re.compile(r"[ \t\u00a0]+")
_MULTINEWLINE_RE = re.compile(r"\n{3,}")
_COMBINING_RE = re.compile(r"[\u0300-\u036f]")


def compact_whitespace(value: str) -> str:
    """Collapse runs of spaces and blank lines without destroying paragraphs."""
    if not value:
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = _MULTISPACE_RE.sub(" ", value)
    return _MULTINEWLINE_RE.sub("\n\n", value).strip()


def normalise(value: str) -> str:
    """Lowercased, accent-stripped, whitespace-collapsed form for matching."""
    if not value:
        return ""
    decomposed = unicodedata.normalize("NFKD", value)
    stripped = _COMBINING_RE.sub("", decomposed)
    return compact_whitespace(stripped).lower()


def extract_urls(text: str) -> list[str]:
    """Return de-duplicated URLs in first-seen order (order preserved for display)."""
    seen: set[str] = set()
    found: list[str] = []
    for match in URL_RE.finditer(text or ""):
        candidate = match.group(0).rstrip(".,;:!?)]}\"'")
        key = candidate.lower()
        if key and key not in seen:
            seen.add(key)
            found.append(candidate)
    return found


def extract_emails(text: str) -> list[str]:
    return _dedupe(EMAIL_RE.findall(text or ""))


def extract_phone_numbers(text: str) -> list[str]:
    return _dedupe(PHONE_RE.findall(text or ""))


def extract_upi_ids(text: str) -> list[str]:
    candidates = _dedupe(UPI_ID_RE.findall(text or ""))
    # Reject email-looking values that use real mail TLDs and no payment handle.
    return [item for item in candidates if not item.lower().endswith((".com", ".org", ".net", ".in"))]


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = value.lower()
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def mask_digits(value: str) -> str:
    """Mask digit runs so OTPs / PINs / account numbers are never persisted."""
    return re.sub(r"\d", "#", value or "")


def snippet_for(text: str, start: int, end: int, radius: int = 45) -> str:
    """Extract a short, digit-masked excerpt around a match."""
    if not text:
        return ""
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    excerpt = compact_whitespace(text[left:right])
    if left > 0:
        excerpt = "…" + excerpt
    if right < len(text):
        excerpt = excerpt + "…"
    return mask_digits(excerpt)[:220]


def keyword_hits(text: str, keywords: list[str]) -> list[tuple[str, int, int]]:
    """Return (keyword, start, end) for the first occurrence of each keyword.

    Matching is performed on the normalised text, so word boundaries are
    already accent- and case-insensitive.
    """
    haystack = normalise(text)
    if not haystack:
        return []
    hits: list[tuple[str, int, int]] = []
    for keyword in keywords:
        needle = normalise(keyword)
        if not needle:
            continue
        index = haystack.find(needle)
        if index != -1:
            hits.append((keyword, index, index + len(needle)))
    return hits


_PHRASE_SPLIT_RE = re.compile(r"[.\n!?;:]+")


def split_sentences(text: str, limit: int = 200) -> list[str]:
    """Naive sentence splitter used for proximity-based rules."""
    parts = [compact_whitespace(part) for part in _PHRASE_SPLIT_RE.split(text or "")]
    return [part for part in parts if part][:limit]


def proximity(positions_a: list[int], positions_b: list[int], window: int = 60) -> bool:
    """True when any element of `positions_a` sits within `window` chars of `positions_b`."""
    for a in positions_a:
        for b in positions_b:
            if abs(a - b) <= window:
                return True
    return False


def is_ipv4(value: str) -> bool:
    if not value or not IPV4_RE.match(value):
        return False
    return all(0 <= int(octet) <= 255 for octet in value.split("."))


def word_count(text: str) -> int:
    return len((text or "").split())


def shannon_entropy(value: str) -> float:
    """Character entropy, used as a weak signal for randomised subdomains."""
    if not value:
        return 0.0
    import math

    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))
