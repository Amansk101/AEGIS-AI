"""Optional external reputation lookups with strict SSRF guards.

AEGIS AI **never visits a submitted URL**. The only outbound calls made here
are API *lookups* against configured reputation providers (Google Safe Browsing,
VirusTotal v3, and Abuse.ch URLhaus). Targets pointing to localhost, private,
loopback or link-local addresses are rejected before any API lookup is attempted.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence

from .base import DetectionResult

logger = logging.getLogger("aegis.reputation")

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def is_safe_public_url(url: str) -> bool:
    """Reject non-http(s) schemes and private/loopback/link-local hosts (no DNS calls)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"}:
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host or host in _LOCAL_HOSTNAMES or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False
    except ValueError:
        # Domain name (not a raw IP literal). Do not resolve DNS here to prevent SSRF/DNS rebinding.
        if "." not in host:
            return False
    return True


def providers_configured() -> bool:
    return bool(
        getattr(settings, "GOOGLE_SAFE_BROWSING_API_KEY", "")
        or getattr(settings, "VIRUSTOTAL_API_KEY", "")
        or getattr(settings, "URLHAUS_ENABLED", False)
    )


def _safe_browsing_lookup(url: str) -> tuple[bool, bool, str]:
    """Return ``(flagged, attempted, detail)``."""
    api_key = getattr(settings, "GOOGLE_SAFE_BROWSING_API_KEY", "")
    if not api_key:
        return False, False, ""

    payload = {
        "client": {"clientId": "aegis-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    timeout = float(getattr(settings, "REPUTATION_TIMEOUT_SECONDS", 6.0))
    request = urllib.request.Request(
        f"{SAFE_BROWSING_ENDPOINT}?key={api_key}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = json.loads(response.read().decode("utf-8") or "{}")
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        logger.warning("Safe Browsing lookup failed for a submitted URL")
        return False, False, ""

    matches = body.get("matches") or []
    if matches:
        threat_types = sorted({str(m.get("threatType", "")) for m in matches if m.get("threatType")})
        return True, True, ", ".join(threat_types)
    return False, True, ""


def _virustotal_lookup(url: str) -> tuple[bool, bool, str]:
    """Query VirusTotal v3 URL report endpoint without fetching the target URL."""
    api_key = getattr(settings, "VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return False, False, ""

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    timeout = float(getattr(settings, "REPUTATION_TIMEOUT_SECONDS", 6.0))
    request = urllib.request.Request(
        f"{VIRUSTOTAL_URL_ENDPOINT}/{url_id}",
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # Unknown to VirusTotal is a clean lookup response, not an outage.
            return False, True, ""
        logger.warning("VirusTotal HTTP %s during URL lookup", exc.code)
        return False, False, ""
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        logger.warning("VirusTotal lookup failed for a submitted URL")
        return False, False, ""

    stats = (((body.get("data") or {}).get("attributes") or {}).get("last_analysis_stats")) or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    if malicious >= 1 or suspicious >= 2:
        return True, True, f"{malicious} malicious, {suspicious} suspicious engine(s)"
    return False, True, ""


def _urlhaus_lookup(url: str) -> tuple[bool, bool, str]:
    """Query Abuse.ch URLhaus API for known malware/phishing distribution URLs."""
    if not getattr(settings, "URLHAUS_ENABLED", False):
        return False, False, ""

    timeout = min(float(getattr(settings, "REPUTATION_TIMEOUT_SECONDS", 6.0)), 3.5)
    encoded = urllib.parse.urlencode({"url": url}).encode("utf-8")
    request = urllib.request.Request(
        URLHAUS_ENDPOINT,
        data=encoded,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = json.loads(response.read().decode("utf-8") or "{}")
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        logger.warning("URLhaus lookup failed for a submitted URL")
        return False, False, ""

    status = (body.get("query_status") or "").lower()
    if status == "ok":
        threat = str(body.get("threat") or "malware_download")
        return True, True, threat
    if status in {"no_results", "invalid_url"}:
        return False, True, ""
    return False, False, ""


def check_url_reputation(url: str) -> DetectionResult:
    """Look an address up against configured providers (never fetches the URL itself)."""
    configured = providers_configured()
    result = DetectionResult(metadata={"reputation_checked": False, "reputation_providers": []})

    if not configured:
        return result

    if not is_safe_public_url(url):
        result.add_limitation(
            "External reputation lookup was skipped because the address is local, private or not a public HTTP(S) URL."
        )
        return result

    enabled_checks: list[tuple[str, callable]] = []
    if getattr(settings, "GOOGLE_SAFE_BROWSING_API_KEY", ""):
        enabled_checks.append(("Google Safe Browsing", _safe_browsing_lookup))
    if getattr(settings, "VIRUSTOTAL_API_KEY", ""):
        enabled_checks.append(("VirusTotal", _virustotal_lookup))
    if getattr(settings, "URLHAUS_ENABLED", False):
        enabled_checks.append(("URLhaus", _urlhaus_lookup))

    attempted_providers: list[str] = []
    flagged_providers: list[str] = []

    for provider_name, fn in enabled_checks:
        flagged, attempted, detail = fn(url)
        if attempted:
            attempted_providers.append(provider_name)
        if flagged:
            flagged_providers.append(provider_name)
            slug = provider_name.lower().replace(" ", "_")
            result.add(
                Evidence.of(
                    key=f"external_reputation_hit_{slug}",
                    category=IndicatorCategory.EXTERNAL_REPUTATION_HIT,
                    label=f"Flagged by {provider_name}",
                    description=(
                        f"{provider_name} reported this address as malicious or unsafe"
                        + (f" ({detail})." if detail else ".")
                    ),
                    severity="CRITICAL",
                    confidence=0.9,
                    snippet=url[:200],
                    source=EvidenceSource.EXTERNAL,
                )
            )

    result.metadata["reputation_providers"] = attempted_providers
    result.metadata["reputation_checked"] = bool(attempted_providers)

    if flagged_providers:
        result.metadata["reputation_flagged_by"] = flagged_providers
    elif not attempted_providers:
        result.add(
            Evidence.of(
                key="external_reputation_unavailable",
                category=IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE,
                label="Reputation check unavailable",
                description=(
                    "External reputation providers are enabled but could not be reached, so this "
                    "verdict relies on local structural analysis only."
                ),
                severity="INFO",
                confidence=0.4,
                source=EvidenceSource.EXTERNAL,
            )
        )
        result.add_limitation(
            "External reputation providers were unreachable, so no third-party check "
            "contributed to this result."
        )
    else:
        result.metadata["reputation_clean"] = True

    return result
