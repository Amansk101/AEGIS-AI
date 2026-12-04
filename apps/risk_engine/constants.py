"""Enumerations shared by every AEGIS AI module.

Keeping these in one place guarantees that the scanner UI, the risk engine,
the report renderer and the admin analytics all speak the same vocabulary.
"""

from django.db import models
from django.utils.translation import gettext_lazy as _


class ScanType(models.TextChoices):
    MESSAGE = "MESSAGE", _("Message Scan")
    URL = "URL", _("URL Scan")
    SCREENSHOT = "SCREENSHOT", _("Screenshot Scan")
    UPI = "UPI", _("UPI Request Analysis")
    QR = "QR", _("QR Code Scan")
    VOICE = "VOICE", _("Voice Scam Analysis")


class RiskLevel(models.TextChoices):
    LOW = "LOW", _("Low")
    MEDIUM = "MEDIUM", _("Medium")
    HIGH = "HIGH", _("High")
    CRITICAL = "CRITICAL", _("Critical")
    # Returned whenever the platform cannot responsibly reach a verdict.
    NEEDS_REVIEW = "NEEDS_REVIEW", _("Needs Review")


class IndicatorCategory(models.TextChoices):
    """Stable machine-readable categories for detected indicators."""

    # Credential & authentication attacks
    OTP_REQUEST = "OTP_REQUEST", "OTP Request"
    PIN_REQUEST = "PIN_REQUEST", "PIN / Card Secret Request"
    CREDENTIAL_REQUEST = "CREDENTIAL_REQUEST", "Password or Login Request"
    KYC_UPDATE_REQUEST = "KYC_UPDATE_REQUEST", "KYC / Re-verification Request"

    # Money movement
    URGENT_PAYMENT_DEMAND = "URGENT_PAYMENT_DEMAND", "Urgent Payment Demand"
    PAYMENT_REQUEST = "PAYMENT_REQUEST", "Payment / Collect Request"
    UPI_COLLECT_REQUEST = "UPI_COLLECT_REQUEST", "UPI Collect Request"

    # Impersonation
    IMPERSONATION_BANK = "IMPERSONATION_BANK", "Bank Impersonation"
    IMPERSONATION_AUTHORITY = "IMPERSONATION_AUTHORITY", "Government / Authority Impersonation"
    IMPERSONATION_BRAND = "IMPERSONATION_BRAND", "Brand or Company Impersonation"

    # Pressure & manipulation
    ACCOUNT_THREAT = "ACCOUNT_THREAT", "Account Suspension Threat"
    URGENCY_PRESSURE = "URGENCY_PRESSURE", "Urgency Pressure"
    FEAR_INTIMIDATION = "FEAR_INTIMIDATION", "Fear or Intimidation"
    REMOTE_ACCESS_REQUEST = "REMOTE_ACCESS_REQUEST", "Remote Access Request"
    SECRECY_REQUEST = "SECRECY_REQUEST", "Secrecy Request"
    SOCIAL_ENGINEERING = "SOCIAL_ENGINEERING", "Social Engineering Language"

    # Lures
    REWARD_LURE = "REWARD_LURE", "Lottery / Prize Lure"
    INVESTMENT_SCHEME = "INVESTMENT_SCHEME", "Investment Pressure or Scheme"
    JOB_SCAM = "JOB_SCAM", "Job / Recruitment Scam"
    DELIVERY_FEE_SCAM = "DELIVERY_FEE_SCAM", "Delivery Fee Scam"
    REFUND_SCAM = "REFUND_SCAM", "Refund Scam"

    # Technical / URL
    SUSPICIOUS_URL = "SUSPICIOUS_URL", "Suspicious Link"
    URL_SHORTENER = "URL_SHORTENER", "URL Shortener"
    IP_HOST_URL = "IP_HOST_URL", "IP Address Host"
    LOOKALIKE_DOMAIN = "LOOKALIKE_DOMAIN", "Lookalike Domain"
    PUNYCODE_URL = "PUNYCODE_URL", "Homograph / Punycode Domain"
    EXCESSIVE_SUBDOMAINS = "EXCESSIVE_SUBDOMAINS", "Excessive Subdomains"
    INSECURE_TRANSPORT = "INSECURE_TRANSPORT", "No HTTPS"
    DANGEROUS_FILE_EXTENSION = "DANGEROUS_FILE_EXTENSION", "Executable or Unsafe File Link"
    EXTERNAL_REPUTATION_HIT = "EXTERNAL_REPUTATION_HIT", "External Reputation Hit"
    EXTERNAL_REPUTATION_UNAVAILABLE = "EXTERNAL_REPUTATION_UNAVAILABLE", "Reputation Check Unavailable"
    NEWLY_REGISTERED_DOMAIN = "NEWLY_REGISTERED_DOMAIN", "Recently Registered Domain"

    # QR / structured payloads
    QR_PAYMENT_PAYLOAD = "QR_PAYMENT_PAYLOAD", "QR Payment Payload"
    OPAQUE_QR_PAYLOAD = "OPAQUE_QR_PAYLOAD", "Unparseable QR Payload"

    # Content quality signals
    UNVERIFIED_SENDER = "UNVERIFIED_SENDER", "Unverified Sender Channel"
    CONTENT_ANOMALY = "CONTENT_ANOMALY", "Content / Language Anomaly"
    OCR_QUALITY = "OCR_QUALITY", "OCR Extraction Quality"
    SCREENSHOT_INCONSISTENCY = "SCREENSHOT_INCONSISTENCY", "Screenshot Inconsistency"
    TRANSCRIPT_QUALITY = "TRANSCRIPT_QUALITY", "Transcript Quality"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE", "Insufficient Evidence"
    OTHER = "OTHER", "Other Evidence"


class EvidenceSource(models.TextChoices):
    RULE = "rule", "Deterministic Rule"
    TEXT_ANALYSIS = "text", "Text Analysis"
    OCR = "ocr", "OCR Extraction"
    TRANSCRIPT = "transcript", "Speech Transcript"
    DECODER = "decoder", "Payload Decoder"
    EXTERNAL = "external", "External Reputation Service"
    ML_MODEL = "ml", "Machine Learning Model"
    USER = "user", "User Provided"
    SYSTEM = "system", "Platform"
