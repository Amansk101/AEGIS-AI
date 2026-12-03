"""Evidence-driven recommendation engine.

Recommendations are derived from *categories that actually fired*, so the user
always sees guidance that matches their evidence rather than generic advice.
"""

from __future__ import annotations

from .constants import IndicatorCategory, RiskLevel
from .schema import Evidence

CATEGORY_RECOMMENDATIONS: dict[str, list[str]] = {
    IndicatorCategory.OTP_REQUEST: [
        "Never share an OTP with anyone — not even someone claiming to be your bank, a courier or a government officer.",
    ],
    IndicatorCategory.PIN_REQUEST: [
        "Never enter or share your UPI PIN, ATM PIN or card PIN. A PIN authorises money leaving your account; it is never needed to receive money.",
    ],
    IndicatorCategory.CREDENTIAL_REQUEST: [
        "Do not type your password, net-banking credentials or card details into any page reached from this message.",
        "Reach your bank or service by typing the official address yourself instead of using the supplied link.",
    ],
    IndicatorCategory.KYC_UPDATE_REQUEST: [
        "Verify any KYC or re-verification request directly inside your bank's official app — never through a link or a phone call.",
    ],
    IndicatorCategory.URGENT_PAYMENT_DEMAND: [
        "Pause. Urgency is a manipulation tactic. Confirm the request through an official channel you already trust.",
        "Do not transfer money until you have independently verified the request with the organisation or person involved.",
    ],
    IndicatorCategory.PAYMENT_REQUEST: [
        "Remember that receiving money never requires you to approve a collect request or enter a PIN.",
    ],
    IndicatorCategory.UPI_COLLECT_REQUEST: [
        "A collect request moves money out of your account. Decline it unless you personally initiated the payment.",
    ],
    IndicatorCategory.IMPERSONATION_BANK: [
        "Banks never ask for OTP, PIN or passwords. Call the number printed on your card or bank statement to verify.",
    ],
    IndicatorCategory.IMPERSONATION_AUTHORITY: [
        "Government agencies and police never demand instant payment over a message or call. Verify through the official portal.",
    ],
    IndicatorCategory.IMPERSONATION_BRAND: [
        "Check the sender's real domain: official mail always comes from the company's own domain, not a lookalike or free mailbox.",
    ],
    IndicatorCategory.ACCOUNT_THREAT: [
        "Threats of immediate suspension are a pressure tactic. Log in directly through the official app to check your account status.",
    ],
    IndicatorCategory.URGENCY_PRESSURE: [
        "Treat artificial deadlines as a warning sign. Slow the conversation down before acting.",
    ],
    IndicatorCategory.FEAR_INTIMIDATION: [
        "Do not act under fear. Talk to someone you trust and report the message.",
    ],
    IndicatorCategory.REMOTE_ACCESS_REQUEST: [
        "Never install AnyDesk, TeamViewer or similar tools at someone else's request — it hands over control of your device and banking apps.",
    ],
    IndicatorCategory.SECRECY_REQUEST: [
        "A legitimate request never requires secrecy from family or bank staff. Tell someone you trust.",
    ],
    IndicatorCategory.SOCIAL_ENGINEERING: [
        "Verify the person's identity using contact details you already had, not the ones they supplied.",
    ],
    IndicatorCategory.REWARD_LURE: [
        "You cannot win a lottery you never entered. Do not pay any 'processing fee' or 'tax' to release a prize.",
    ],
    IndicatorCategory.INVESTMENT_SCHEME: [
        "Guaranteed or unusually high returns are a classic fraud signal. Check the entity with a registered financial regulator.",
    ],
    IndicatorCategory.JOB_SCAM: [
        "Legitimate employers never ask candidates to pay a deposit, training fee or equipment charge.",
    ],
    IndicatorCategory.DELIVERY_FEE_SCAM: [
        "Track parcels through the courier's official website or app; small 'redelivery fees' are a common lure.",
    ],
    IndicatorCategory.REFUND_SCAM: [
        "Refunds are credited back to the original payment method. Approving a collect request is not a refund.",
    ],
    IndicatorCategory.SUSPICIOUS_URL: [
        "Do not open the link. If you already did, do not enter any credentials and check your accounts for unfamiliar activity.",
        "Report the link so it can be added to the AEGIS AI threat intelligence database.",
    ],
    IndicatorCategory.URL_SHORTENER: [
        "Shortened links hide their destination. Expand or preview the link before opening it.",
    ],
    IndicatorCategory.IP_HOST_URL: [
        "A reputable service does not host a login page on a raw IP address. Close the page.",
    ],
    IndicatorCategory.LOOKALIKE_DOMAIN: [
        "The domain imitates a known brand. Verify the spelling carefully and prefer the official app.",
    ],
    IndicatorCategory.PUNYCODE_URL: [
        "This address mixes character sets to imitate another domain. Do not trust the visible text of the link.",
    ],
    IndicatorCategory.EXCESSIVE_SUBDOMAINS: [
        "Long chains of subdomains are used to bury the real domain. Read the address from the right-hand side.",
    ],
    IndicatorCategory.INSECURE_TRANSPORT: [
        "This address does not use HTTPS, so traffic is not encrypted. Avoid entering any information.",
    ],
    IndicatorCategory.DANGEROUS_FILE_EXTENSION: [
        "Do not download or open the linked file — it may install malware.",
    ],
    IndicatorCategory.EXTERNAL_REPUTATION_HIT: [
        "An external reputation provider flagged this address. Treat it as unsafe until proven otherwise.",
    ],
    IndicatorCategory.NEWLY_REGISTERED_DOMAIN: [
        "Fraud domains are often days old. Be cautious with recently created sites, especially those requesting payment.",
    ],
    IndicatorCategory.QR_PAYMENT_PAYLOAD: [
        "Check the payee name shown by your payment app before approving. A QR code is never required to receive money.",
    ],
    IndicatorCategory.OPAQUE_QR_PAYLOAD: [
        "The QR payload could not be interpreted. Only scan codes from a source you trust.",
    ],
    IndicatorCategory.UNVERIFIED_SENDER: [
        "Confirm the sender through a channel you independently trust before responding.",
    ],
    IndicatorCategory.SCREENSHOT_INCONSISTENCY: [
        "A screenshot is not proof of payment. Confirm settlement in your own bank or UPI app.",
    ],
    IndicatorCategory.OCR_QUALITY: [
        "Image quality limited text extraction. Re-upload a sharper screenshot or correct the text before re-scanning.",
    ],
    IndicatorCategory.TRANSCRIPT_QUALITY: [
        "Audio quality limited transcription. Review and correct the transcript, then re-run the analysis.",
    ],
    IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE: [
        "External reputation checks were unavailable, so this verdict relies on local analysis only.",
    ],
}

LEVEL_RECOMMENDATIONS: dict[str, list[str]] = {
    RiskLevel.CRITICAL: [
        "Do not act on this content. If you already shared credentials, OTP or money, contact your bank immediately and freeze the affected account.",
        "Report the incident at your national cybercrime portal (in India: cybercrime.gov.in or 1930) and preserve the original message as evidence.",
    ],
    RiskLevel.HIGH: [
        "Treat this as dangerous. Do not click links, approve requests or send money.",
        "If you already interacted with the sender, change the affected passwords and enable two-factor authentication.",
    ],
    RiskLevel.MEDIUM: [
        "Be cautious. Verify the sender and the request through an official channel before taking any action.",
    ],
    RiskLevel.LOW: [
        "Stay attentive. No strong indicators were found, but new fraud patterns appear constantly — verify before sharing money or information.",
    ],
    RiskLevel.NEEDS_REVIEW: [
        "AEGIS AI could not reach a reliable verdict. Provide more context (full message, clearer image or correct transcript) and analyse again.",
        "When in doubt, verify with the official organisation before acting.",
    ],
}

BASE_DISCLAIMERS: list[str] = [
    "AEGIS AI reports likelihood of fraud based on the evidence supplied; it is not proof that a message, link or payment is safe or fraudulent.",
]


def build_recommendations(evidence: list[Evidence], level: str, limit: int = 8) -> list[str]:
    """Return a de-duplicated, prioritised recommendation list."""
    ordered: list[str] = []

    for message in LEVEL_RECOMMENDATIONS.get(level, []):
        ordered.append(message)

    # Preserve the order in which categories were detected.
    seen_categories: list[str] = []
    for item in evidence:
        if item.category not in seen_categories:
            seen_categories.append(item.category)

    for category in seen_categories:
        for message in CATEGORY_RECOMMENDATIONS.get(category, []):
            if message not in ordered:
                ordered.append(message)

    for message in BASE_DISCLAIMERS:
        if message not in ordered:
            ordered.append(message)

    return ordered[:limit]
