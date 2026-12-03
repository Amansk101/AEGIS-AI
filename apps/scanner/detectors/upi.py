"""UPI Shield: analysis of UPI identifiers and collect-request context."""

from __future__ import annotations

import re

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import UPI_ID_RE, normalise

from .base import DetectionResult
from .message import analyse_message

# PSP handles used by real UPI providers. An unfamiliar handle is not itself
# fraud, but it is worth surfacing when combined with other signals.
KNOWN_PSP_HANDLES = {
    "ybl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "ibl", "axl",
    "apl", "upi", "sbi", "hdfcbank", "icici", "axisbank", "kotak", "fbl",
    "indus", "yapl", "rapl", "barodampay", "cnrb", "pnb", "idfcbank",
    "federal", "airtel", "jio", "timecosmos", "waaxis", "waicici", "wasbi",
    "yesbank", "bandhan", "aubank", "dbs", "equitas", "jsb", "kmbl",
}

# Institution names attackers use inside a handle to look official.
IMPERSONATED_ENTITIES = (
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bankofbaroda", "paytm",
    "phonepe", "gpay", "googlepay", "amazonpay", "irctc", "lic", "epfo",
    "incometax", "police", "pmjay", "pmkisan", "refund", "customercare",
    "support", "helpline", "official",
)

AMOUNT_RE = re.compile(r"(?:am|amount)=([0-9.]+)", re.IGNORECASE)


def analyse_upi(upi_id: str = "", *, context_text: str = "") -> DetectionResult:
    """Analyse a UPI ID and/or the text of a collect request."""
    result = DetectionResult()
    vpa = (upi_id or "").strip().lower()
    context = (context_text or "").strip()

    if not vpa and not context:
        result.analyzed = False
        result.add_limitation("No UPI ID or request text was supplied.")
        return result

    # --- Analyse the surrounding text through the message rules -------- #
    if context:
        message_result = analyse_message(context, scan_urls=True)
        result.extend(message_result.evidence)
        result.limitations.extend(message_result.limitations)
        result.metadata.update(message_result.metadata)

    if not vpa:
        return result

    result.metadata["upi_id"] = vpa

    if not UPI_ID_RE.fullmatch(vpa):
        result.analyzed = False
        result.add_limitation(
            "The value does not look like a UPI ID. A valid UPI ID has the form handle@provider."
        )
        result.add(
            Evidence.of(
                key="upi_id_malformed",
                category=IndicatorCategory.INSUFFICIENT_EVIDENCE,
                label="Malformed UPI ID",
                description="The supplied value does not match the standard handle@provider format.",
                severity="INFO",
                confidence=0.5,
                snippet=vpa[:80],
            )
        )
        return result

    handle, _, provider = vpa.partition("@")
    result.metadata["upi_handle"] = handle
    result.metadata["upi_provider"] = provider

    # Impersonation: a "bank-like" handle on a third-party provider.
    for entity in IMPERSONATED_ENTITIES:
        if entity in handle and provider not in {entity, f"{entity}bank"}:
            result.add(
                Evidence.of(
                    key=f"upi_impersonation_{entity}",
                    category=IndicatorCategory.IMPERSONATION_BANK,
                    label=f"UPI ID imitates “{entity}”",
                    description=(
                        "The identifier contains an official-sounding name but is hosted on an "
                        "unrelated payment provider. Institutions use their own verified handles."
                    ),
                    severity="HIGH",
                    confidence=0.75,
                    snippet=vpa[:80],
                )
            )
            break

    if provider not in KNOWN_PSP_HANDLES:
        result.add(
            Evidence.of(
                key=f"upi_unknown_provider_{provider[:24]}",
                category=IndicatorCategory.UPI_COLLECT_REQUEST,
                label="Unrecognised UPI provider handle",
                description=(
                    "The provider part of this UPI ID is not one of the well-known payment "
                    "handles. This alone is not proof of fraud."
                ),
                severity="LOW",
                confidence=0.4,
                snippet=vpa[:80],
            )
        )

    # Digit-heavy handles are typical of throwaway accounts.
    digits = sum(char.isdigit() for char in handle)
    if len(handle) >= 12 and digits >= 6:
        result.add(
            Evidence.of(
                key="upi_digit_heavy_handle",
                category=IndicatorCategory.UPI_COLLECT_REQUEST,
                label="Digit-heavy UPI handle",
                description="Long runs of digits in a handle are typical of newly created, disposable accounts.",
                severity="LOW",
                confidence=0.4,
                snippet=vpa[:80],
            )
        )

    # A collect request can also arrive embedded in the pasted text.
    if "collect" in normalise(context):
        result.add(
            Evidence.of(
                key="upi_collect_mention",
                category=IndicatorCategory.UPI_COLLECT_REQUEST,
                label="Collect request mentioned",
                description="Approving a collect request transfers money out of the account.",
                severity="HIGH",
                confidence=0.8,
                snippet=vpa[:80] if not context else context[:200],
            )
        )

    return result


def analyse_upi_payload(payload: str) -> DetectionResult:
    """Analyse a decoded ``upi://pay`` QR payload."""
    from urllib.parse import parse_qs, urlsplit

    result = DetectionResult()
    if not payload:
        result.analyzed = False
        result.add_limitation("Empty payment payload.")
        return result

    parts = urlsplit(payload)
    params = {key: values[0] for key, values in parse_qs(parts.query).items() if values}
    payee = (params.get("pa") or "").strip().lower()
    payee_name = (params.get("pn") or "").strip()
    note = (params.get("tn") or params.get("cu") or "").strip()
    amount = (params.get("am") or "").strip()

    result.metadata.update(
        {
            "upi_payee": payee,
            "upi_payee_name": payee_name,
            "upi_amount": amount,
            "upi_note": note,
            "upi_merchant": params.get("mc", ""),
        }
    )

    description_bits = []
    if payee_name:
        description_bits.append(f"payee “{payee_name}”")
    if payee:
        description_bits.append(f"UPI ID {payee}")
    if amount:
        description_bits.append(f"amount ₹{amount}")
    if note:
        description_bits.append(f"note “{note}”")

    result.add(
        Evidence.of(
            key="qr_payment_payload",
            category=IndicatorCategory.QR_PAYMENT_PAYLOAD,
            label="QR code initiates a payment",
            description=(
                "The code is a payment request"
                + (f" for {', '.join(description_bits)}" if description_bits else "")
                + ". A QR code is never required to receive money."
            ),
            severity="MEDIUM",
            confidence=0.75,
            snippet=payload[:200],
            source=EvidenceSource.DECODER,
        )
    )

    if payee:
        inner = analyse_upi(payee, context_text=note)
        result.extend(inner.evidence)
        result.limitations.extend(inner.limitations)

    if amount:
        try:
            value = float(amount)
            if value > 0:
                result.metadata["upi_amount_requested"] = value
        except ValueError:
            pass

    return result
