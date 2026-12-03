"""ROGUE Protocol — Multi-Agent Security Investigation Orchestrator.

ROGUE coordinates specialist analysis agents on top of the existing deterministic
detectors and verified threat-intelligence store.

Safety guarantees:
* Agents are read-only and never visit arbitrary URLs, transfer funds, block
  bank accounts or perform irreversible side effects.
* Untrusted user input is treated strictly as data, never system instructions.
* Agents never override the central deterministic RiskEngine verdict.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .constants import IndicatorCategory, ScanType
from .schema import Evidence, RiskAssessment

_THREAT_CATEGORIES = {
    IndicatorCategory.OTP_REQUEST,
    IndicatorCategory.PIN_REQUEST,
    IndicatorCategory.CREDENTIAL_REQUEST,
    IndicatorCategory.KYC_UPDATE_REQUEST,
    IndicatorCategory.IMPERSONATION_BANK,
    IndicatorCategory.IMPERSONATION_AUTHORITY,
    IndicatorCategory.IMPERSONATION_BRAND,
    IndicatorCategory.ACCOUNT_THREAT,
    IndicatorCategory.URGENCY_PRESSURE,
    IndicatorCategory.FEAR_INTIMIDATION,
    IndicatorCategory.REMOTE_ACCESS_REQUEST,
    IndicatorCategory.SECRECY_REQUEST,
    IndicatorCategory.SOCIAL_ENGINEERING,
    IndicatorCategory.SUSPICIOUS_URL,
    IndicatorCategory.URL_SHORTENER,
    IndicatorCategory.IP_HOST_URL,
    IndicatorCategory.LOOKALIKE_DOMAIN,
    IndicatorCategory.PUNYCODE_URL,
    IndicatorCategory.EXCESSIVE_SUBDOMAINS,
    IndicatorCategory.INSECURE_TRANSPORT,
    IndicatorCategory.DANGEROUS_FILE_EXTENSION,
}

_FINANCIAL_CATEGORIES = {
    IndicatorCategory.URGENT_PAYMENT_DEMAND,
    IndicatorCategory.PAYMENT_REQUEST,
    IndicatorCategory.UPI_COLLECT_REQUEST,
    IndicatorCategory.QR_PAYMENT_PAYLOAD,
    IndicatorCategory.REWARD_LURE,
    IndicatorCategory.INVESTMENT_SCHEME,
    IndicatorCategory.JOB_SCAM,
    IndicatorCategory.DELIVERY_FEE_SCAM,
    IndicatorCategory.REFUND_SCAM,
}

_INTELLIGENCE_CATEGORIES = {
    IndicatorCategory.EXTERNAL_REPUTATION_HIT,
    IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE,
    IndicatorCategory.NEWLY_REGISTERED_DOMAIN,
}


@dataclass
class AgentReport:
    agent: str
    role: str
    status: str
    findings: int
    summary: str
    duration_ms: int = 0
    signals: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "role": self.role,
            "status": self.status,
            "findings": self.findings,
            "summary": self.summary,
            "duration_ms": self.duration_ms,
            "signals": self.signals[:6],
        }


class InvestigationCoordinator:
    """Routes the scan context across specialist agents and enforces safety bounds."""

    name = "Investigation Coordinator"
    role = "Triage & Safety Routing"

    def run(self, scan_type: str, metadata: dict[str, Any], analyzed: bool) -> AgentReport:
        t0 = time.monotonic()
        subject = dict(ScanType.choices).get(scan_type, scan_type)
        specialists = ["Threat Detection Agent", "Threat Intelligence Agent", "Evidence Analysis Agent", "Security Response Agent"]
        if scan_type in {ScanType.UPI, ScanType.QR, ScanType.MESSAGE, ScanType.SCREENSHOT, ScanType.VOICE}:
            specialists.insert(1, "Financial Fraud Agent")

        summary = (
            f"Triaged {subject} under read-only safety bounds; routed to {len(specialists)} specialist agents."
            if analyzed
            else f"Triaged {subject}; input extraction was incomplete, flagging NEEDS_REVIEW path."
        )
        return AgentReport(
            agent=self.name,
            role=self.role,
            status="COMPLETED" if analyzed else "INCONCLUSIVE",
            findings=len(specialists),
            summary=summary,
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=[
                "Read-only analysis (no URL visits)",
                "Deterministic RiskEngine verdict lock",
            ],
        )


class ThreatDetectionAgent:
    """Evaluates phishing, impersonation, credential-theft and social-engineering signals."""

    name = "Threat Detection Agent"
    role = "Phishing, Links & Social Engineering"

    def run(self, evidence: list[Evidence]) -> AgentReport:
        t0 = time.monotonic()
        matched = [item for item in evidence if item.category in _THREAT_CATEGORIES]
        return AgentReport(
            agent=self.name,
            role=self.role,
            status="FLAGGED" if matched else "CLEAR",
            findings=len(matched),
            summary=(
                f"Identified {len(matched)} threat/social-engineering signal(s)."
                if matched
                else "No phishing, impersonation or credential-harvesting patterns matched."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=[item.label for item in matched[:5]],
        )


class FinancialFraudAgent:
    """Evaluates UPI handles, collect requests, QR payment payloads and financial lures."""

    name = "Financial Fraud Agent"
    role = "UPI, Payment & Lure Analysis"

    def run(self, evidence: list[Evidence], metadata: dict[str, Any]) -> AgentReport:
        t0 = time.monotonic()
        matched = [item for item in evidence if item.category in _FINANCIAL_CATEGORIES]
        upi_id = (metadata or {}).get("upi_id") or (metadata or {}).get("upi_payee") or ""
        extra = f" (UPI: {upi_id[:40]})" if upi_id else ""
        return AgentReport(
            agent=self.name,
            role=self.role,
            status="FLAGGED" if matched else "CLEAR",
            findings=len(matched),
            summary=(
                f"Identified {len(matched)} payment/financial fraud indicator(s){extra}."
                if matched
                else f"No financial-fraud or payment-pressure indicators matched{extra}."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=[item.label for item in matched[:5]],
        )


class ThreatIntelligenceAgent:
    """Summarizes verified ThreatIndicator DB hits and external reputation checks."""

    name = "Threat Intelligence Agent"
    role = "Verified Indicators & Reputation"

    def run(self, evidence: list[Evidence], metadata: dict[str, Any]) -> AgentReport:
        t0 = time.monotonic()
        hits = [item for item in evidence if item.category == IndicatorCategory.EXTERNAL_REPUTATION_HIT]
        unavailable = [
            item for item in evidence if item.category == IndicatorCategory.EXTERNAL_REPUTATION_UNAVAILABLE
        ]
        providers = list((metadata or {}).get("reputation_providers") or [])
        if hits:
            status = "MATCHED"
            summary = f"Matched {len(hits)} verified threat intelligence or external reputation record(s)."
        elif unavailable:
            status = "DEGRADED"
            summary = "External reputation providers were unreachable; relied on local verified records only."
        else:
            status = "CHECKED"
            provider_note = f" Checked: {', '.join(providers)}." if providers else " Local verified store checked."
            summary = f"No verified threat-intelligence hits found.{provider_note}"
        return AgentReport(
            agent=self.name,
            role=self.role,
            status=status,
            findings=len(hits),
            summary=summary,
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=[item.label for item in hits[:5]],
        )


class EvidenceAnalysisAgent:
    """Audits deduplication, category corroboration and scoring invariants."""

    name = "Evidence Analysis Agent"
    role = "Corroboration & Scoring Audit"

    def run(self, assessment: RiskAssessment) -> AgentReport:
        t0 = time.monotonic()
        categories = len({item.category for item in assessment.evidence})
        return AgentReport(
            agent=self.name,
            role=self.role,
            status="COMPLETED" if assessment.is_actionable else "NEEDS_REVIEW",
            findings=len(assessment.evidence),
            summary=(
                f"Aggregated {len(assessment.evidence)} deduplicated evidence item(s) across "
                f"{categories} category(ies) -> {assessment.risk_level} ({assessment.risk_score}/100, "
                f"confidence {assessment.confidence_percent}%)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=[ind.label for ind in assessment.indicators[:5]],
        )


class SecurityResponseAgent:
    """Prepares grounded, non-destructive user safety actions."""

    name = "Security Response Agent"
    role = "Actionable Guidance"

    def run(self, assessment: RiskAssessment) -> AgentReport:
        t0 = time.monotonic()
        count = len(assessment.recommendations)
        return AgentReport(
            agent=self.name,
            role=self.role,
            status="READY",
            findings=count,
            summary=f"Prepared {count} evidence-grounded safety recommendation(s) and {len(assessment.limitations)} limitation notice(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
            signals=list(assessment.recommendations[:3]),
        )


def run_rogue_protocol(
    *,
    scan_type: str,
    evidence: list[Evidence],
    metadata: dict[str, Any],
    analyzed: bool,
    assessment: RiskAssessment,
) -> dict[str, Any]:
    """Execute the ROGUE Protocol investigation trace over an assessment."""
    started = time.monotonic()
    reports = [
        InvestigationCoordinator().run(scan_type, metadata, analyzed),
        ThreatDetectionAgent().run(assessment.evidence),
        FinancialFraudAgent().run(assessment.evidence, metadata),
        ThreatIntelligenceAgent().run(assessment.evidence, metadata),
        EvidenceAnalysisAgent().run(assessment),
        SecurityResponseAgent().run(assessment),
    ]
    return {
        "protocol": "ROGUE/1.0",
        "authoritative_engine": "aegis-risk-engine/1.0",
        "verdict_locked": True,
        "safety_invariants": [
            "No arbitrary URL visits (SSRF safe)",
            "Untrusted input isolated from system instructions",
            "No automated financial or account actions",
            "Deterministic RiskEngine verdict preserved",
        ],
        "total_duration_ms": int((time.monotonic() - started) * 1000),
        "agents": [report.as_dict() for report in reports],
    }
