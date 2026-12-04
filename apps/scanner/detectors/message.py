"""Message / SMS / e-mail / chat fraud analysis.

Design principle (from the AEGIS AI specification): **a single common keyword
is never enough**. Almost every rule below therefore requires a *topic* term
(otp, kyc, parcel …) and a *request or pressure* term (share, immediately,
approve …) to appear close to one another before it contributes evidence.
"""

from __future__ import annotations

from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import extract_upi_ids, extract_urls, word_count

from .base import (
    DetectionResult,
    caps_ratio,
    contains_any,
    correlated_terms,
    punctuation_bursts,
    snippet_around,
)
from .url import analyse_text_urls

# NOTE: Machine-learning inference for the text modality is applied centrally
# in apps.scanner.services._finalise via apps.ml.inference.analyse. Detectors
# stay deterministic; the ML prediction becomes one evidence item among many
# and never overrides the risk engine verdict.

# --- Vocabulary --------------------------------------------------------- #

REQUEST_VERBS = (
    "share", "send", "provide", "tell", "enter", "forward", "confirm", "reply",
    "give", "submit", "update", "verify", "validate", "approve", "click",
    "re-enter", "reenter", "fill", "type", "mandatory",
)

OTP_TERMS = ("otp", "one time password", "one-time password", "verification code",
             "security code", "authentication code", "6 digit code", "six digit code",
             "one time pin")

PIN_TERMS = ("upi pin", "atm pin", "card pin", "mpin", "m-pin", "pin number",
             "pin code", "your pin", "bank pin", "debit card pin", "4 digit pin")

CREDENTIAL_TERMS = ("password", "net banking", "netbanking", "internet banking",
                    "login id", "user id", "username", "cvv", "card number",
                    "debit card details", "credit card details", "account number",
                    "banking password", "internet banking password",
                    "banking credentials", "atm card number")

KYC_TERMS = ("kyc", "re-kyc", "rekyc", "know your customer", "re verification",
             "re-verification", "update your kyc", "kyc update", "pan update",
             "aadhaar update", "link your aadhaar", "pan card link",
             "video kyc", "complete your kyc")

URGENCY_TERMS = ("immediately", "urgent", "urgently", "right now", "asap",
                 "within 24 hours", "within 24 hrs", "within 2 hours",
                 "last date", "today itself", "hurry", "final notice",
                 "act now", "expires today", "before it is too late",
                 "only few hours", "limited time", "within an hour")

THREAT_TERMS = ("account will be blocked", "account will be suspended",
                "will be deactivated", "will be closed", "will be frozen",
                "your account has been suspended", "account suspended",
                "blocked permanently", "service will be stopped",
                "account blocked", "sim will be blocked", "card will be blocked",
                "electricity will be disconnected", "connection will be disconnected")

FEAR_TERMS = ("arrest", "arrested", "fir", "legal action", "police case",
              "court notice", "penalty", "fine of", "non-bailable",
              "digital arrest", "jail", "cyber cell", "money laundering",
              "narcotics", "summons", "warrant")

PAYMENT_TERMS = ("pay", "payment", "transfer", "send money", "deposit", "remit",
                 "neft", "imps", "rtgs", "upi", "processing fee",
                 "registration fee", "clearance fee", "customs duty",
                 "penalty amount", "advance payment", "security deposit")

COLLECT_TERMS = ("collect request", "approve the request", "approve this request",
                 "request money", "upi request", "money request",
                 "accept the request", "approve the payment request",
                 "approve collect", "pending request")

REMOTE_ACCESS_TERMS = ("anydesk", "teamviewer", "quick support", "quicksupport",
                       "ultraviewer", "rustdesk", "screen share", "screen sharing",
                       "remote access", "share your screen", "install this app",
                       "install the app", "download this app")

SECRECY_TERMS = ("don't tell anyone", "do not tell anyone", "keep this confidential",
                 "keep it confidential", "between us", "do not inform",
                 "don't inform anyone", "do not discuss", "keep this secret",
                 "not to inform", "without informing")

REWARD_TERMS = ("lottery", "lucky draw", "you have won", "you won", "prize money",
                "jackpot", "gift voucher", "claim your prize", "cash prize",
                "scratch card", "free gift", "won rupees", "lucky winner")

INVESTMENT_TERMS = ("guaranteed return", "guaranteed profit", "double your money",
                    "risk free investment", "high returns", "trading tips",
                    "crypto investment", "investment plan", "multiply your money",
                    "sure shot", "profit guarantee", "daily profit",
                    "assured returns", "trading group")

JOB_TERMS = ("work from home", "part time job", "part-time job", "job opening",
             "registration fee", "security deposit", "joining fee",
             "training fee", "refundable deposit", "data entry job",
             "earn from home", "online job", "task based")

DELIVERY_TERMS = ("parcel", "courier", "shipment", "delivery", "redelivery",
                  "re-delivery", "package", "consignment", "customs clearance",
                  "india post", "courier boy")

REFUND_TERMS = ("refund", "cashback", "cash back", "reversal", "money back",
                "failed transaction", "double debit", "excess charge")

BANK_NAMES = ("sbi", "state bank", "hdfc", "icici", "axis bank", "kotak",
              "punjab national bank", "pnb", "bank of baroda", "yes bank",
              "idfc", "canara bank", "union bank", "indusind", "federal bank",
              "your bank", "the bank", "bank manager", "bank officer")

AUTHORITY_NAMES = ("police", "cbi", "income tax department", "trai", "customs",
                   "court", "gst department", "enforcement directorate",
                   "cyber crime", "narcotics", "traffic challan", "epfo",
                   "uidai", "income tax", "crime branch", "traffic police")

BRAND_NAMES = ("amazon", "flipkart", "netflix", "google pay", "phonepe", "paytm",
               "whatsapp", "facebook", "instagram", "microsoft", "apple", "jio",
               "airtel", "vodafone", "bsnl", "lic", "irctc", "dhl", "fedex",
               "bluedart", "swiggy", "zomato", "myntra")

IMPERSONATION_PHRASES = ("i am calling from", "calling from the bank",
                         "this is your bank", "speaking from", "on behalf of",
                         "from the department of", "your relationship manager",
                         "customer care", "helpline")

SENDER_CONTEXT = ("dear customer", "dear user", "dear account holder",
                  "dear sir/madam", "valued customer", "dear member",
                  "dear beneficiary")

MIN_USABLE_CHARS = 25


def _add(result: DetectionResult, **kwargs) -> None:
    result.add(Evidence.of(source=EvidenceSource.RULE, **kwargs))


def analyse_message(text: str, *, scan_urls: bool = True) -> DetectionResult:
    """Analyse free-text content (SMS, e-mail body, chat message, transcript)."""
    result = DetectionResult()
    clean = (text or "").strip()

    if len(clean) < MIN_USABLE_CHARS:
        result.analyzed = False
        result.add_limitation(
            "The message was too short to analyse reliably. Paste the complete text and try again."
        )
        result.metadata["character_count"] = len(clean)
        result.metadata["word_count"] = word_count(clean)
        return result

    result.metadata["character_count"] = len(clean)
    result.metadata["word_count"] = word_count(clean)

    # --- Credential & authentication attacks --------------------------- #
    matched, _kw, snippet = correlated_terms(clean, OTP_TERMS, REQUEST_VERBS)
    if matched:
        _add(
            result,
            key="otp_request",
            category=IndicatorCategory.OTP_REQUEST,
            label="OTP requested from the recipient",
            description=(
                "The message mentions a one-time password together with a request to share, "
                "enter or forward it. No legitimate organisation ever asks for an OTP."
            ),
            severity="CRITICAL",
            confidence=0.9,
            snippet=snippet,
        )

    matched, _kw, snippet = correlated_terms(clean, PIN_TERMS, REQUEST_VERBS)
    if matched:
        _add(
            result,
            key="pin_request",
            category=IndicatorCategory.PIN_REQUEST,
            label="UPI / card PIN requested",
            description=(
                "The message refers to a PIN alongside a request to enter or share it. A PIN "
                "authorises money leaving an account; it is never required to receive money."
            ),
            severity="CRITICAL",
            confidence=0.9,
            snippet=snippet,
        )

    matched, _kw, snippet = correlated_terms(clean, CREDENTIAL_TERMS, REQUEST_VERBS)
    if matched:
        _add(
            result,
            key="credential_request",
            category=IndicatorCategory.CREDENTIAL_REQUEST,
            label="Password or banking credentials requested",
            description=(
                "The message asks for a password, card or banking credential. Genuine "
                "institutions never request these over a message or call."
            ),
            severity="HIGH",
            confidence=0.85,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, KYC_TERMS, REQUEST_VERBS + URGENCY_TERMS)
    if matched:
        _add(
            result,
            key="kyc_update_request",
            category=IndicatorCategory.KYC_UPDATE_REQUEST,
            label="KYC / re-verification demanded",
            description=(
                "A KYC or re-verification action is being demanded. KYC is completed inside the "
                "official banking app, never through a link in a message."
            ),
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    # --- Money movement -------------------------------------------------- #
    matched, _kw, snippet = correlated_terms(clean, PAYMENT_TERMS, URGENCY_TERMS + THREAT_TERMS)
    if matched:
        _add(
            result,
            key="urgent_payment_demand",
            category=IndicatorCategory.URGENT_PAYMENT_DEMAND,
            label="Payment demanded under pressure",
            description=(
                "A payment is being requested together with urgency or a threat of consequences, "
                "a combination typical of extortion-style fraud."
            ),
            severity="HIGH",
            confidence=0.85,
            snippet=snippet,
        )
    elif contains_any(clean, PAYMENT_TERMS):
        kw = contains_any(clean, PAYMENT_TERMS)
        _add(
            result,
            key="payment_request",
            category=IndicatorCategory.PAYMENT_REQUEST,
            label="Payment or transfer mentioned",
            description=f"The message references a payment (“{kw}”). Verify the request independently before sending money.",
            severity="LOW",
            confidence=0.5,
            snippet=snippet_around(clean, kw),
        )

    matched, kw, snippet = correlated_terms(clean, COLLECT_TERMS, None)
    if matched:
        _add(
            result,
            key="upi_collect_request",
            category=IndicatorCategory.UPI_COLLECT_REQUEST,
            label="UPI collect request mentioned",
            description=(
                "A collect request moves money *out* of the account. Approving a request is never "
                "required to receive a payment."
            ),
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    # --- Impersonation --------------------------------------------------- #
    matched, kw, snippet = correlated_terms(clean, BANK_NAMES, REQUEST_VERBS + THREAT_TERMS)
    if matched:
        _add(
            result,
            key="impersonation_bank",
            category=IndicatorCategory.IMPERSONATION_BANK,
            label="Claims to be a bank while demanding action",
            description=(
                "The message presents itself as a bank and asks for action. Banks do not ask "
                "customers to share OTP, PIN or passwords."
            ),
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, AUTHORITY_NAMES, PAYMENT_TERMS + FEAR_TERMS + REQUEST_VERBS)
    if matched:
        _add(
            result,
            key="impersonation_authority",
            category=IndicatorCategory.IMPERSONATION_AUTHORITY,
            label="Claims to represent a government authority",
            description=(
                "The message invokes a police, tax or regulatory authority to pressure the "
                "recipient. Genuine agencies communicate through official written notices."
            ),
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, BRAND_NAMES, REQUEST_VERBS + REWARD_TERMS + THREAT_TERMS)
    if matched:
        _add(
            result,
            key="impersonation_brand",
            category=IndicatorCategory.IMPERSONATION_BRAND,
            label="Uses a company name to demand action",
            description=(
                f"The message refers to “{kw.title()}” and asks the recipient to act. Check the "
                "sender's real domain: official mail comes from the company's own domain."
            ),
            severity="MEDIUM",
            confidence=0.7,
            snippet=snippet,
        )

    # --- Pressure & manipulation ----------------------------------------- #
    matched, kw, snippet = correlated_terms(clean, THREAT_TERMS, None)
    if matched:
        _add(
            result,
            key="account_threat",
            category=IndicatorCategory.ACCOUNT_THREAT,
            label="Threatens account suspension",
            description="The message threatens to block, suspend or close a service to force a fast reaction.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, URGENCY_TERMS, None)
    if matched:
        _add(
            result,
            key="urgency_pressure",
            category=IndicatorCategory.URGENCY_PRESSURE,
            label=f"Artificial urgency (“{kw}”)",
            description="Artificial deadlines are a manipulation tactic designed to prevent verification.",
            severity="LOW",
            confidence=0.55,
            snippet=snippet_around(clean, kw),
        )

    matched, kw, snippet = correlated_terms(clean, FEAR_TERMS, None)
    if matched:
        _add(
            result,
            key="fear_intimidation",
            category=IndicatorCategory.FEAR_INTIMIDATION,
            label="Uses fear of legal consequences",
            description="The message uses arrest, penalty or court language to intimidate the recipient.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, REMOTE_ACCESS_TERMS, None)
    if matched:
        _add(
            result,
            key="remote_access_request",
            category=IndicatorCategory.REMOTE_ACCESS_REQUEST,
            label="Remote-access tool mentioned",
            description=(
                "Remote-access software mentioned in a payment or support context hands control of "
                "the device — and the banking apps on it — to the other party."
            ),
            severity="CRITICAL",
            confidence=0.9,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, SECRECY_TERMS, None)
    if matched:
        _add(
            result,
            key="secrecy_request",
            category=IndicatorCategory.SECRECY_REQUEST,
            label="Asks the recipient to keep it secret",
            description="A legitimate request never requires secrecy from family, bank staff or the police.",
            severity="MEDIUM",
            confidence=0.75,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, IMPERSONATION_PHRASES + SENDER_CONTEXT, None)
    if matched:
        _add(
            result,
            key="social_engineering",
            category=IndicatorCategory.SOCIAL_ENGINEERING,
            label="Impersonal, authority-style address",
            description="The message uses generic authority or call-centre phrasing typical of social engineering.",
            severity="LOW",
            confidence=0.5,
            snippet=snippet_around(clean, kw),
        )

    # --- Lures ------------------------------------------------------------ #
    matched, kw, snippet = correlated_terms(clean, REWARD_TERMS, PAYMENT_TERMS + REQUEST_VERBS, window=120)
    if matched:
        _add(
            result,
            key="reward_lure",
            category=IndicatorCategory.REWARD_LURE,
            label="Prize or lottery lure",
            description="The message claims the recipient has won something and asks for action or a fee.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, INVESTMENT_TERMS, None)
    if matched:
        _add(
            result,
            key="investment_scheme",
            category=IndicatorCategory.INVESTMENT_SCHEME,
            label="Unrealistic investment returns promised",
            description="Guaranteed or unusually high returns are a classic investment fraud signal.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, JOB_TERMS, PAYMENT_TERMS + REQUEST_VERBS, window=120)
    if matched:
        _add(
            result,
            key="job_scam",
            category=IndicatorCategory.JOB_SCAM,
            label="Job offer requiring payment",
            description="Legitimate employers never ask candidates to pay a deposit, training or joining fee.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, DELIVERY_TERMS, PAYMENT_TERMS + URGENCY_TERMS, window=120)
    if matched:
        _add(
            result,
            key="delivery_fee_scam",
            category=IndicatorCategory.DELIVERY_FEE_SCAM,
            label="Parcel / delivery fee demanded",
            description="Small 'redelivery' or 'customs' fees attached to a courier message are a common lure.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    matched, kw, snippet = correlated_terms(clean, REFUND_TERMS, REQUEST_VERBS + COLLECT_TERMS, window=120)
    if matched:
        _add(
            result,
            key="refund_scam",
            category=IndicatorCategory.REFUND_SCAM,
            label="Refund offered in exchange for action",
            description="Refunds are credited back to the original payment method; approving a collect request is not a refund.",
            severity="HIGH",
            confidence=0.8,
            snippet=snippet,
        )

    # --- Embedded artefacts ------------------------------------------------ #
    upi_ids = extract_upi_ids(clean)
    if upi_ids:
        result.metadata["upi_ids_found"] = upi_ids
        _add(
            result,
            key="upi_id_present",
            category=IndicatorCategory.PAYMENT_REQUEST,
            label="UPI ID embedded in the message",
            description=f"The message contains {len(upi_ids)} UPI identifier(s). Verify the payee name inside the payment app.",
            severity="LOW",
            confidence=0.55,
            snippet=", ".join(upi_ids[:3]),
        )

    if scan_urls:
        urls = extract_urls(clean)
        if urls:
            result.metadata["urls_found"] = urls
            url_result = analyse_text_urls(clean, check_reputation=False)
            result.extend(url_result.evidence)
            result.metadata.update({k: v for k, v in url_result.metadata.items() if k != "urls_found"})

    # --- Content anomalies -------------------------------------------------- #
    ratio = caps_ratio(clean)
    if ratio > 0.55:
        _add(
            result,
            key="excessive_capitals",
            category=IndicatorCategory.CONTENT_ANOMALY,
            label="Unusually high use of capital letters",
            description="Heavy capitalisation is a pressure device common in bulk fraud messages.",
            severity="LOW",
            confidence=0.4,
        )

    if punctuation_bursts(clean) >= 2:
        _add(
            result,
            key="excessive_punctuation",
            category=IndicatorCategory.CONTENT_ANOMALY,
            label="Repeated exclamation or question marks",
            description="Repeated punctuation is used to create alarm, a weak but recognisable pattern.",
            severity="LOW",
            confidence=0.4,
        )

    if not upi_ids and not extract_urls(clean) and contains_any(clean, SENDER_CONTEXT):
        _add(
            result,
            key="unverified_sender_channel",
            category=IndicatorCategory.UNVERIFIED_SENDER,
            label="Impersonal sender with no verifiable channel",
            description="The message addresses the recipient generically and offers no verifiable point of contact.",
            severity="LOW",
            confidence=0.4,
        )

    return result
