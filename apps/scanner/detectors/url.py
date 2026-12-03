"""URL phishing intelligence.

The module analyses the *syntax and structure* of an address as text. It never
opens the link, never resolves it and never renders the page.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import is_ipv4, shannon_entropy

from .base import DetectionResult, contains_any
from .reputation import check_url_reputation

# Well-known link shorteners hide the real destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bitly.com", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc", "lnkd.in", "s.id", "v.gd", "soo.gd", "clck.ru", "shorte.st",
}

# TLDs that are heavily abused because they are free or near-free.
HIGH_RISK_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link",
                  "work", "loan", "review", "country", "stream", "download",
                  "racing", "win", "bid", "party", "science", "gdn", "mom"}

DANGEROUS_EXTENSIONS = {
    ".exe", ".apk", ".apks", ".scr", ".bat", ".cmd", ".com", ".pif", ".msi",
    ".vbs", ".js", ".jse", ".jar", ".ps1", ".hta", ".dll", ".iso", ".img",
    ".lnk", ".reg", ".wsf", ".cpl", ".gadget", ".jar", ".msc", ".xll",
}

# Phrases attackers put in the path/host of a credential-harvesting page.
PHISHING_PATH_WORDS = (
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "banking", "netbanking",
    "password", "recover", "unlock", "validate", "kyc", "wallet", "refund",
    "reward", "claim", "invoice", "support", "helpdesk",
)

# brand phrase -> registrable domains that legitimately use it.
OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "sbicard.com"),
    "state bank of india": ("onlinesbi.sbi", "sbi.co.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com", "hdfcbank.net"),
    "icici": ("icicibank.com", "icicibank.co.in"),
    "axis": ("axisbank.com", "axisbank.co.in"),
    "kotak": ("kotak.com", "kotakbank.com"),
    "pnb": ("pnbindia.in", "pnb.co.in"),
    "bank of baroda": ("bankofbaroda.in", "bankofbaroda.com"),
    "yes bank": ("yesbank.in",),
    "amazon": ("amazon.in", "amazon.com", "amazon.co.uk", "amazonpay.in"),
    "flipkart": ("flipkart.com",),
    "netflix": ("netflix.com",),
    "paytm": ("paytm.com", "paytmbank.com", "paytmmall.com"),
    "phonepe": ("phonepe.com",),
    "google pay": ("google.com", "pay.google.com"),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "irctc": ("irctc.co.in", "irctc.in"),
    "jio": ("jio.com", "jiomart.com"),
    "airtel": ("airtel.in", "airtel.com"),
    "lic": ("licindia.in", "licindia.com"),
    "epfo": ("epfindia.gov.in", "epfindia.com"),
    "uidai": ("uidai.gov.in",),
    "incometax": ("incometax.gov.in", "incometaxindia.gov.in"),
    "dhl": ("dhl.com", "dhl.co.in"),
    "fedex": ("fedex.com",),
    "bluedart": ("bluedart.com",),
    "indian post": ("indiapost.gov.in", "indiapost.com"),
}

# Common second-level structures so the registrable domain can be derived
# without shipping a full public-suffix list.
MULTI_PART_SUFFIXES = {
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in",
    "gov.in", "nic.in", "res.in", "edu.in", "mil.in", "co.uk", "org.uk",
    "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
    "com.br", "com.sg", "com.my", "co.za", "com.pk", "com.bd", "com.np",
}

HOST_RE = re.compile(r"^[a-z0-9.\-]+$")


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 extraction (e.g. ``a.b.example.co.in`` -> ``example.co.in``)."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def normalise_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    return raw


def _has_dangerous_extension(path: str) -> str:
    lowered = (path or "").lower()
    for extension in DANGEROUS_EXTENSIONS:
        if lowered.endswith(extension):
            return extension
    return ""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "5": "s", "@": "a", "$": "s"})


def _lookalike_brand(host: str, registrable: str) -> tuple[str, str]:
    """Return ``(brand, kind)`` where kind is 'impersonation' or 'typosquatting'."""
    haystack = host.lower()
    collapsed = haystack.replace("-", "").replace(".", "")
    leet_collapsed = collapsed.translate(_LEET_MAP)

    for brand, allowed in OFFICIAL_DOMAINS.items():
        if registrable in allowed:
            continue
        phrase = brand.replace(" ", "")
        if phrase in collapsed or phrase in leet_collapsed:
            return brand, "impersonation"

    # Check edit distance of the registrable domain label against official domains.
    reg_label = (registrable.split(".")[0] if registrable else "").translate(_LEET_MAP)
    if len(reg_label) >= 4:
        for brand, allowed in OFFICIAL_DOMAINS.items():
            if registrable in allowed:
                continue
            for official in allowed:
                official_label = official.split(".")[0]
                if len(official_label) < 4:
                    continue
                dist = _levenshtein(reg_label, official_label)
                if 1 <= dist <= (1 if len(official_label) <= 5 else 2):
                    return brand, "typosquatting"
    return "", ""


def analyse_url(url: str, *, check_reputation: bool = True) -> DetectionResult:
    """Analyse a single address and return structured evidence."""
    result = DetectionResult()
    raw = normalise_url(url)
    if not raw:
        result.analyzed = False
        result.add_limitation("No address was supplied.")
        return result

    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    if not host:
        result.analyzed = False
        result.add_limitation("The supplied link could not be parsed as a web address.")
        result.add(
            Evidence.of(
                key="url_unparseable",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="Unparseable address",
                description="The link does not contain a usable host name.",
                severity="INFO",
                confidence=0.4,
            )
        )
        return result

    registrable = registrable_domain(host)
    labels = host.split(".")
    tld = labels[-1] if labels else ""
    try:
        parsed_port = parts.port
    except ValueError:
        parsed_port = None

    leftmost = labels[0] if labels else ""
    entropy_val = round(shannon_entropy(leftmost), 2) if leftmost else 0.0
    is_ip = is_ipv4(host)
    is_shortener = registrable in SHORTENERS or host in SHORTENERS
    is_punycode = "xn--" in host

    result.metadata.update({
        "host": host,
        "registrable_domain": registrable,
        "scheme": parts.scheme,
        "url_breakdown": {
            "scheme": parts.scheme,
            "host": host,
            "registrable_domain": registrable,
            "tld": tld,
            "subdomain_count": max(0, len(labels) - 2),
            "port": parsed_port,
            "path": (parts.path or "/")[:200],
            "is_ip": is_ip,
            "is_shortener": is_shortener,
            "is_punycode": is_punycode,
            "entropy": entropy_val,
        },
    })

    # --- Transport security ------------------------------------------- #
    if parts.scheme != "https":
        result.add(
            Evidence.of(
                key="insecure_transport",
                category=IndicatorCategory.INSECURE_TRANSPORT,
                label="Address does not use HTTPS",
                description="Traffic to this address is not encrypted, so anything entered can be intercepted.",
                severity="MEDIUM",
                confidence=0.75,
                snippet=raw[:200],
            )
        )

    # --- IP address host ---------------------------------------------- #
    if is_ipv4(host):
        result.add(
            Evidence.of(
                key="ip_host_url",
                category=IndicatorCategory.IP_HOST_URL,
                label="Page hosted on a raw IP address",
                description="Reputable services use a domain name; a login page served from a bare IP address is a strong indicator of phishing.",
                severity="HIGH",
                confidence=0.8,
                snippet=host,
            )
        )

    # --- Punycode / homograph ----------------------------------------- #
    if "xn--" in host:
        result.add(
            Evidence.of(
                key="punycode_url",
                category=IndicatorCategory.PUNYCODE_URL,
                label="Homograph (punycode) domain",
                description="The address mixes character sets to imitate a familiar domain. The visible text of the link cannot be trusted.",
                severity="HIGH",
                confidence=0.85,
                snippet=host,
            )
        )

    # --- Credential obfuscation with '@' ------------------------------ #
    if "@" in (parts.netloc or ""):
        result.add(
            Evidence.of(
                key="url_userinfo_obfuscation",
                category=IndicatorCategory.SUSPICIOUS_URL,
                label="Link hides its real destination",
                description="Everything before the '@' is ignored by the browser, a common trick to make a malicious address look legitimate.",
                severity="HIGH",
                confidence=0.85,
                snippet=raw[:200],
            )
        )

    # --- Link shortener ----------------------------------------------- #
    if registrable in SHORTENERS or host in SHORTENERS:
        result.add(
            Evidence.of(
                key="url_shortener",
                category=IndicatorCategory.URL_SHORTENER,
                label="Shortened link",
                description="The real destination is hidden behind a link shortener.",
                severity="MEDIUM",
                confidence=0.7,
                snippet=host,
            )
        )

    # --- Excessive subdomains ----------------------------------------- #
    labels = host.split(".")
    if len(labels) >= 5:
        result.add(
            Evidence.of(
                key="excessive_subdomains",
                category=IndicatorCategory.EXCESSIVE_SUBDOMAINS,
                label="Unusually deep subdomain chain",
                description="Long chains of subdomains are used to bury the real domain; read the address from the right-hand side.",
                severity="MEDIUM",
                confidence=0.65,
                snippet=host,
            )
        )
    elif len(labels) == 4:
        result.add(
            Evidence.of(
                key="many_subdomains",
                category=IndicatorCategory.EXCESSIVE_SUBDOMAINS,
                label="Multiple subdomains",
                description="The address uses several subdomains, which may conceal the registrable domain.",
                severity="LOW",
                confidence=0.55,
                snippet=host,
            )
        )

    # --- Lookalike / typosquatting brand ------------------------------ #
    lookalike, lookalike_kind = _lookalike_brand(host, registrable)
    if lookalike:
        result.metadata["url_breakdown"]["lookalike_brand"] = lookalike
        label = (
            f"Typosquatting resembling {lookalike.title()}"
            if lookalike_kind == "typosquatting"
            else f"Imitates {lookalike.title()}"
        )
        result.add(
            Evidence.of(
                key="lookalike_domain",
                category=IndicatorCategory.LOOKALIKE_DOMAIN,
                label=label,
                description=(
                    f"The address resembles or imitates “{lookalike}” ({lookalike_kind}) "
                    "but is not hosted on that organisation's official domain."
                ),
                severity="HIGH",
                confidence=0.8,
                snippet=host,
            )
        )

    # --- High-risk TLD ------------------------------------------------- #
    tld = labels[-1] if labels else ""
    if tld in HIGH_RISK_TLDS:
        result.add(
            Evidence.of(
                key=f"high_risk_tld_{tld}",
                category=IndicatorCategory.SUSPICIOUS_URL,
                label=f"Domain uses a frequently abused .{tld} extension",
                description="This top-level domain is disproportionately used by fraud campaigns because registration is free or very cheap.",
                severity="MEDIUM",
                confidence=0.6,
                snippet=host,
            )
        )

    # --- Credential-harvesting keywords -------------------------------- #
    decoded_path = unquote(parts.path or "").lower()
    combined = f"{host}{parts.path or ''}".lower()
    matched_word = contains_any(combined, PHISHING_PATH_WORDS)
    if matched_word and not lookalike:
        # Only weak/medium on its own: plenty of real sites use these words.
        result.add(
            Evidence.of(
                key="credential_keyword_in_url",
                category=IndicatorCategory.SUSPICIOUS_URL,
                label=f"Credential-related wording in the address (“{matched_word}”)",
                description="The link contains wording typical of a fake login or verification page. On its own this is a weak signal.",
                severity="LOW",
                confidence=0.5,
                snippet=raw[:200],
            )
        )

    # --- Dangerous file ------------------------------------------------ #
    extension = _has_dangerous_extension(parts.path or "")
    if extension:
        result.add(
            Evidence.of(
                key=f"dangerous_extension_{extension.lstrip('.')}",
                category=IndicatorCategory.DANGEROUS_FILE_EXTENSION,
                label=f"Links to a {extension} file",
                description="This address points at an executable or script file, which may install malware when opened.",
                severity="HIGH",
                confidence=0.85,
                snippet=raw[:200],
            )
        )

    # --- Non-standard port --------------------------------------------- #
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port not in {80, 443}:
        result.add(
            Evidence.of(
                key=f"nonstandard_port_{port}",
                category=IndicatorCategory.SUSPICIOUS_URL,
                label=f"Unusual network port ({port})",
                description="Legitimate public websites rarely serve content on a non-standard port.",
                severity="MEDIUM",
                confidence=0.6,
                snippet=host,
            )
        )

    # --- Randomised subdomain ------------------------------------------ #
    if len(labels) >= 3:
        leftmost = labels[0]
        if len(leftmost) >= 12 and shannon_entropy(leftmost) > 3.4 and "-" not in leftmost:
            result.add(
                Evidence.of(
                    key="randomised_subdomain",
                    category=IndicatorCategory.SUSPICIOUS_URL,
                    label="Randomly generated subdomain",
                    description="The subdomain looks machine-generated, a pattern associated with automated phishing kits.",
                    severity="LOW",
                    confidence=0.5,
                    snippet=host,
                )
            )

    # --- Excessive hyphens / digits in the domain ---------------------- #
    if registrable:
        if registrable.count("-") >= 2:
            result.add(
                Evidence.of(
                    key="hyphenated_domain",
                    category=IndicatorCategory.SUSPICIOUS_URL,
                    label="Heavily hyphenated domain",
                    description="Multiple hyphens in the domain name are common in lookalike addresses.",
                    severity="LOW",
                    confidence=0.5,
                    snippet=registrable,
                )
            )
        digits = sum(char.isdigit() for char in registrable)
        if digits >= 4:
            result.add(
                Evidence.of(
                    key="digit_heavy_domain",
                    category=IndicatorCategory.SUSPICIOUS_URL,
                    label="Digit-heavy domain name",
                    description="Domains containing long runs of digits are frequently auto-generated.",
                    severity="LOW",
                    confidence=0.5,
                    snippet=registrable,
                )
            )

    # --- Optional external reputation ---------------------------------- #
    if check_reputation:
        reputation = check_url_reputation(raw)
        result.extend(reputation.evidence)
        result.limitations.extend(reputation.limitations)
        result.metadata.update(reputation.metadata)

    return result


def analyse_text_urls(text: str, *, check_reputation: bool = False) -> DetectionResult:
    """Run URL analysis over every address found in a block of text."""
    from apps.risk_engine.text import extract_urls

    result = DetectionResult()
    urls = extract_urls(text or "")
    result.metadata["urls_found"] = urls

    for url in urls[:5]:
        inner = analyse_url(url, check_reputation=check_reputation)
        # Namespace keys so two different links cannot collapse into one item.
        for item in inner.evidence:
            result.add(
                Evidence(
                    key=f"{item.key}::{url.lower()[:80]}",
                    category=item.category,
                    label=item.label,
                    description=item.description,
                    weight=item.weight,
                    confidence=item.confidence,
                    snippet=item.snippet or url[:200],
                    source=item.source,
                    severity=item.severity,
                )
            )
        result.limitations.extend(inner.limitations)

    return result
