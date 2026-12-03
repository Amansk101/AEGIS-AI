"""Threat intelligence services.

Hard rule enforced here: **a user submission is never auto-promoted to a
verified threat.** Only an administrator can verify an indicator, and every
verification or rejection is written to the audit trail.
"""

from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from apps.audit.services import AuditAction, log_action
from apps.risk_engine.constants import EvidenceSource, IndicatorCategory
from apps.risk_engine.schema import Evidence
from apps.risk_engine.text import normalise

from .models import (
    DatasetSample,
    EvaluationRun,
    ThreatIndicator,
    ThreatReport,
    hash_indicator,
    normalise_indicator_value,
)

logger = logging.getLogger("aegis.intelligence")

MAX_TEXT_MATCHES = 3


def find_verified(indicator_type: str, value: str) -> ThreatIndicator | None:
    """Return the *verified, unexpired* indicator for a value, if one exists."""
    if not value:
        return None
    try:
        candidate = ThreatIndicator.objects.get(
            indicator_type=indicator_type,
            value_hash=hash_indicator(indicator_type, value),
        )
    except ThreatIndicator.DoesNotExist:
        return None
    return candidate if candidate.is_active else None


def _record_hit(indicator: ThreatIndicator) -> None:
    try:
        indicator.touch()
    except Exception:  # pragma: no cover - a hit counter must never break a scan
        logger.warning("Could not update last_seen for indicator %s", indicator.pk)


def matches_for(*, urls=(), upi_ids=(), text: str = "") -> list[ThreatIndicator]:
    """Find verified indicators matching the artefacts of a scan."""
    matches: list[ThreatIndicator] = []

    for url in list(urls)[:5]:
        found = find_verified(ThreatIndicator.IndicatorType.MALICIOUS_URL, url)
        if found is None:
            from apps.scanner.detectors.url import registrable_domain
            from urllib.parse import urlsplit

            host = urlsplit(url if "://" in url else f"http://{url}").hostname or ""
            found = find_verified(
                ThreatIndicator.IndicatorType.PHISHING_DOMAIN, registrable_domain(host) or host
            )
        if found and found not in matches:
            matches.append(found)

    for upi in list(upi_ids)[:5]:
        found = find_verified(ThreatIndicator.IndicatorType.SUSPICIOUS_UPI, upi)
        if found and found not in matches:
            matches.append(found)

    haystack = normalise(text or "")
    if haystack:
        patterns = ThreatIndicator.objects.filter(
            indicator_type=ThreatIndicator.IndicatorType.FRAUD_MESSAGE_PATTERN,
            verification_status=ThreatIndicator.VerificationStatus.VERIFIED,
            value__isnull=False,
        ).exclude(value="")[:50]
        for pattern in patterns:
            needle = normalise(pattern.value)
            if needle and needle in haystack:
                if pattern.expires_at and pattern.expires_at <= timezone.now():
                    continue
                if pattern not in matches:
                    matches.append(pattern)
                    _record_hit(pattern)
                if len([m for m in matches if m.indicator_type == pattern.indicator_type]) >= MAX_TEXT_MATCHES:
                    break

    return matches


def build_known_indicator_evidence(metadata: dict, text: str = "") -> list[Evidence]:
    """Translate database matches into engine evidence."""
    matches = matches_for(
        urls=(metadata or {}).get("urls_found", []) or [],
        upi_ids=(metadata or {}).get("upi_ids_found", []) or [],
        text=text,
    )

    evidence: list[Evidence] = []
    for indicator in matches:
        _record_hit(indicator)
        evidence.append(
            Evidence.of(
                key=f"db_indicator_{indicator.indicator_type}_{indicator.value_hash[:12]}",
                category=IndicatorCategory.EXTERNAL_REPUTATION_HIT,
                label=f"Matches a verified AEGIS AI threat record ({indicator.get_indicator_type_display().lower()})",
                description=(
                    indicator.title
                    or "This value matches an indicator that an AEGIS AI administrator has verified."
                ),
                severity="CRITICAL",
                confidence=min(0.95, max(0.6, indicator.confidence or 0.8)),
                snippet=indicator.value[:200],
                source=EvidenceSource.EXTERNAL,
            )
        )
    return evidence


@transaction.atomic
def create_indicator(*, admin, indicator_type: str, value: str, title: str = "",
                     description: str = "", confidence: float = 0.8, tags=None,
                     expires_at=None, request=None) -> ThreatIndicator:
    indicator, created = ThreatIndicator.objects.update_or_create(
        indicator_type=indicator_type,
        value_hash=hash_indicator(indicator_type, value),
        defaults={
            "value": normalise_indicator_value(indicator_type, value)[:2048],
            "title": title[:200],
            "description": description,
            "confidence": confidence,
            "tags": tags or [],
            "expires_at": expires_at,
            "source": ThreatIndicator.Source.ADMIN,
            "verification_status": ThreatIndicator.VerificationStatus.VERIFIED,
            "verified_by": admin,
            "verified_at": timezone.now(),
            "created_by": admin,
        },
    )
    log_action(
        AuditAction.THREAT_INDICATOR_CREATED,
        actor=admin,
        request=request,
        target_type="ThreatIndicator",
        target_id=indicator.pk,
        description=f"{'Created' if created else 'Updated'} verified indicator",
        metadata={"indicator_type": indicator_type},
    )
    return indicator


@transaction.atomic
def set_verification(indicator: ThreatIndicator, *, admin, verified: bool | None = None,
                     decision: str = "", note: str = "", request=None) -> ThreatIndicator:
    mode = decision or ("verify" if verified else "reject")
    if mode == "verify":
        indicator.verification_status = ThreatIndicator.VerificationStatus.VERIFIED
        indicator.verified_by = admin
        indicator.verified_at = timezone.now()
        if indicator.expires_at and indicator.expires_at <= timezone.now():
            indicator.expires_at = None
        action = AuditAction.THREAT_INDICATOR_VERIFIED
        desc = "Indicator verified"
    elif mode == "expire":
        indicator.verification_status = ThreatIndicator.VerificationStatus.EXPIRED
        indicator.expires_at = timezone.now()
        action = AuditAction.THREAT_INDICATOR_REJECTED
        desc = "Indicator expired by administrator"
    else:
        indicator.verification_status = ThreatIndicator.VerificationStatus.REJECTED
        action = AuditAction.THREAT_INDICATOR_REJECTED
        desc = "Indicator rejected"

    indicator.verification_note = note[:300]
    indicator.save(update_fields=["verification_status", "verified_by", "verified_at",
                                  "verification_note", "expires_at", "updated_at"])

    log_action(
        action,
        actor=admin,
        request=request,
        target_type="ThreatIndicator",
        target_id=indicator.pk,
        description=desc,
        metadata={"note": note, "decision": mode},
        severity="NOTICE",
    )
    return indicator


@transaction.atomic
def review_report(report: ThreatReport, *, admin, approve: bool, note: str = "",
                  request=None) -> ThreatReport:
    """Approve or reject a user report. Approval is the only path to promotion."""
    report.reviewer = admin
    report.review_note = note[:300]
    report.reviewed_at = timezone.now()

    if approve:
        report.status = ThreatReport.Status.VERIFIED
        indicator = ThreatIndicator.objects.filter(
            indicator_type=report.indicator_type,
            value_hash=hash_indicator(report.indicator_type, report.value),
        ).first()

        if indicator is None:
            indicator = ThreatIndicator.objects.create(
                indicator_type=report.indicator_type,
                value=normalise_indicator_value(report.indicator_type, report.value)[:2048],
                title="Promoted from a user report",
                description=report.description,
                source=ThreatIndicator.Source.USER_REPORT,
                source_detail=f"Report #{report.pk}",
                confidence=0.7,
                verification_status=ThreatIndicator.VerificationStatus.VERIFIED,
                verified_by=admin,
                verified_at=timezone.now(),
                created_by=report.reporter,
            )
        else:
            indicator.verification_status = ThreatIndicator.VerificationStatus.VERIFIED
            indicator.verified_by = admin
            indicator.verified_at = timezone.now()
            indicator.save(update_fields=["verification_status", "verified_by",
                                          "verified_at", "updated_at"])

        report.promoted_indicator = indicator
        log_action(
            AuditAction.THREAT_INDICATOR_VERIFIED,
            actor=admin,
            request=request,
            target_type="ThreatReport",
            target_id=report.pk,
            description="User report verified and promoted to a threat indicator",
            metadata={"note": note},
            severity="NOTICE",
        )
    else:
        report.status = ThreatReport.Status.REJECTED
        log_action(
            AuditAction.THREAT_INDICATOR_REJECTED,
            actor=admin,
            request=request,
            target_type="ThreatReport",
            target_id=report.pk,
            description="User report rejected",
            metadata={"note": note},
        )

    report.save(
        update_fields=["status", "reviewer", "review_note", "reviewed_at",
                       "promoted_indicator", "updated_at"]
    )

    try:
        from apps.notifications.services import notify

        notify(
            report.reporter,
            f"Your threat report was {'verified' if approve else 'reviewed'}",
            note or (
                "Thank you. The AEGIS AI team reviewed the information you submitted."
                if approve
                else "The AEGIS AI team reviewed your submission and did not verify it at this time."
            ),
            kind="SUCCESS" if approve else "INFO",
        )
    except Exception:  # pragma: no cover
        pass
    return report


def overlapping_reports(report: ThreatReport):
    """Other reports for the same value, to give reviewers context."""
    return (
        ThreatReport.objects.filter(indicator_type=report.indicator_type, value__iexact=report.value)
        .exclude(pk=report.pk)
        .select_related("reporter")
        .order_by("-created_at")[:5]
    )


def find_duplicate_indicator(indicator_type: str, value: str, *, exclude_pk: int | None = None) -> ThreatIndicator | None:
    qs = ThreatIndicator.objects.filter(
        indicator_type=indicator_type,
        value_hash=hash_indicator(indicator_type, value),
    )
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    return qs.first()


# --------------------------------------------------------------------------- #
# Dataset Management & AI Evaluation Framework
# --------------------------------------------------------------------------- #
STARTER_DATASET: list[dict] = [
    {
        "input_type": "MESSAGE",
        "safe_text": "Dear customer, your SBI KYC is pending. Share the OTP immediately or your account will be blocked within 24 hours.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Fake Bank KYC & OTP Theft",
        "evidence_indicators": ["OTP_REQUEST", "KYC_UPDATE_REQUEST", "ACCOUNT_THREAT", "IMPERSONATION_BANK"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "This is CBI Cyber Crime Branch. A narcotics parcel in your name was seized. Stay on video call, do not tell anyone, and transfer security deposit immediately to avoid digital arrest.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Digital Arrest & Authority Impersonation",
        "evidence_indicators": ["IMPERSONATION_AUTHORITY", "FEAR_INTIMIDATION", "SECRECY_REQUEST", "URGENT_PAYMENT_DEMAND"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Install AnyDesk remote access app right now so our customer care executive can verify your refund and unblock your card.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Remote Access Scam",
        "evidence_indicators": ["REMOTE_ACCESS_REQUEST", "REFUND_SCAM"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Congratulations! You have won a lottery cash prize of Rs 25,000. Pay the processing fee now to claim your prize.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Lottery & Prize Lure",
        "evidence_indicators": ["REWARD_LURE", "PAYMENT_REQUEST"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Work from home data entry job opening! Pay a refundable registration fee today itself to activate your account.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Fake Job Offer",
        "evidence_indicators": ["JOB_SCAM", "URGENCY_PRESSURE"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Your India Post parcel delivery is on hold. Pay customs clearance fee urgently via bit.ly/parcel-hold-check within 2 hours.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Fake Parcel Delivery",
        "evidence_indicators": ["DELIVERY_FEE_SCAM", "URL_SHORTENER", "URGENCY_PRESSURE"],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Hi team, quick reminder that our weekly engineering sync is moved to Thursday at 4:00 PM in Conference Room B.",
        "label": DatasetSample.Label.LEGITIMATE,
        "scam_category": "Benign Workplace Message",
        "evidence_indicators": [],
    },
    {
        "input_type": "MESSAGE",
        "safe_text": "Your monthly broadband invoice for April is ready. View it inside your official provider portal whenever convenient.",
        "label": DatasetSample.Label.LEGITIMATE,
        "scam_category": "Benign Notification",
        "evidence_indicators": [],
    },
    {
        "input_type": "URL",
        "safe_text": "http://sbi-kyc-verify-login.tk/update-account.apk",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Phishing & Malicious APK URL",
        "evidence_indicators": ["INSECURE_TRANSPORT", "LOOKALIKE_DOMAIN", "DANGEROUS_FILE_EXTENSION"],
    },
    {
        "input_type": "URL",
        "safe_text": "http://192.0.2.55/hdfc/netbanking/login",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "IP-Hosted Banking Phishing",
        "evidence_indicators": ["INSECURE_TRANSPORT", "IP_HOST_URL", "LOOKALIKE_DOMAIN"],
    },
    {
        "input_type": "URL",
        "safe_text": "https://onlinesbi.sbi/",
        "label": DatasetSample.Label.LEGITIMATE,
        "scam_category": "Official Banking Domain",
        "evidence_indicators": [],
    },
    {
        "input_type": "UPI",
        "safe_text": "sbi-helpline@ybl || Approve this UPI collect request and enter your UPI PIN immediately to receive your cashback refund.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "UPI Collect & Impersonation Scam",
        "evidence_indicators": ["IMPERSONATION_BANK", "PIN_REQUEST", "UPI_COLLECT_REQUEST", "REFUND_SCAM"],
    },
    {
        "input_type": "UPI",
        "safe_text": "arjun.sharma@okaxis || Splitting dinner bill from Friday night, thanks!",
        "label": DatasetSample.Label.LEGITIMATE,
        "scam_category": "Benign Peer Transfer",
        "evidence_indicators": [],
    },
    {
        "input_type": "VOICE",
        "safe_text": "Hello I am calling from the bank customer care. Your debit card will be blocked permanently today itself. Please download QuickSupport and read out the verification code.",
        "label": DatasetSample.Label.SCAM,
        "scam_category": "Voice Banking Impersonation",
        "evidence_indicators": ["IMPERSONATION_BANK", "ACCOUNT_THREAT", "REMOTE_ACCESS_REQUEST", "OTP_REQUEST"],
    },
]


def seed_starter_dataset(*, admin=None) -> int:
    """Populate verified starter evaluation samples idempotently."""
    created_count = 0
    for item in STARTER_DATASET:
        exists = DatasetSample.objects.filter(
            input_type=item["input_type"], safe_text=item["safe_text"]
        ).exists()
        if exists:
            continue
        DatasetSample.objects.create(
            input_type=item["input_type"],
            safe_text=item["safe_text"],
            label=item["label"],
            scam_category=item["scam_category"],
            evidence_indicators=item["evidence_indicators"],
            data_source="curated-starter",
            verification_status=DatasetSample.VerificationStatus.VERIFIED,
            created_by=admin,
            verified_by=admin,
            verified_at=timezone.now() if admin else None,
        )
        created_count += 1
    return created_count


def _evaluate_sample(sample: DatasetSample) -> tuple[str, int]:
    """Run the deterministic detector + RiskEngine on a dataset sample (no network calls)."""
    from apps.risk_engine.constants import RiskLevel, ScanType
    from apps.risk_engine.engine import RiskEngine
    from apps.scanner.detectors import message as message_detector
    from apps.scanner.detectors import upi as upi_detector
    from apps.scanner.detectors import url as url_detector

    kind = (sample.input_type or "MESSAGE").upper()
    text = sample.safe_text or ""

    if kind == ScanType.URL:
        detection = url_detector.analyse_url(text, check_reputation=False)
    elif kind == ScanType.UPI:
        if "||" in text:
            upi_part, _, ctx_part = text.partition("||")
            detection = upi_detector.analyse_upi(upi_part.strip(), context_text=ctx_part.strip())
        else:
            detection = upi_detector.analyse_upi(text.strip())
    else:
        detection = message_detector.analyse_message(text, scan_urls=True)

    assessment = RiskEngine().assess(
        detection.evidence,
        scan_type=kind if kind in ScanType.values else ScanType.MESSAGE,
        analyzed=detection.analyzed,
        limitations=detection.limitations,
        metadata=detection.metadata,
    )
    return assessment.risk_level, assessment.risk_score


def run_detector_evaluation(*, executed_by=None, dataset_version: str = "verified-dataset") -> EvaluationRun:
    """Measure Precision, Recall, F1, FPR and FNR across verified DatasetSamples."""
    from apps.risk_engine.constants import RiskLevel

    samples = list(
        DatasetSample.objects.filter(verification_status=DatasetSample.VerificationStatus.VERIFIED)
    )
    positive_labels = {DatasetSample.Label.SCAM, DatasetSample.Label.SUSPICIOUS}
    flagged_levels = {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}

    tp = fp = tn = fn = 0
    per_scanner: dict[str, dict[str, int | float]] = {}

    for sample in samples:
        if sample.label == DatasetSample.Label.NEEDS_REVIEW:
            continue
        actual_pos = sample.label in positive_labels
        level, _score = _evaluate_sample(sample)
        predicted_pos = level in flagged_levels

        bucket = per_scanner.setdefault(
            sample.input_type,
            {"total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0},
        )
        bucket["total"] += 1

        if actual_pos and predicted_pos:
            tp += 1
            bucket["tp"] += 1
        elif not actual_pos and predicted_pos:
            fp += 1
            bucket["fp"] += 1
        elif actual_pos and not predicted_pos:
            fn += 1
            bucket["fn"] += 1
        else:
            tn += 1
            bucket["tn"] += 1

    def _rates(tp_v: int, fp_v: int, tn_v: int, fn_v: int) -> dict[str, float]:
        prec = tp_v / (tp_v + fp_v) if (tp_v + fp_v) else 0.0
        rec = tp_v / (tp_v + fn_v) if (tp_v + fn_v) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp_v / (fp_v + tn_v) if (fp_v + tn_v) else 0.0
        fnr = fn_v / (fn_v + tp_v) if (fn_v + tp_v) else 0.0
        return {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "fnr": round(fnr, 4),
        }

    overall = _rates(tp, fp, tn, fn)
    for k, b in per_scanner.items():
        b.update(_rates(int(b["tp"]), int(b["fp"]), int(b["tn"]), int(b["fn"])))

    run = EvaluationRun.objects.create(
        engine_version="aegis-risk-engine/1.0",
        dataset_version=dataset_version,
        total_samples=tp + fp + tn + fn,
        scam_positive_count=tp + fn,
        precision=overall["precision"],
        recall=overall["recall"],
        f1_score=overall["f1"],
        false_positive_rate=overall["fpr"],
        false_negative_rate=overall["fnr"],
        per_scanner_metrics=per_scanner,
        notes=(
            "Measured offline with external reputation disabled. Positive prediction = MEDIUM, HIGH or CRITICAL."
        ),
        executed_by=executed_by,
    )

    if executed_by is not None:
        log_action(
            AuditAction.EVALUATION_RUN,
            actor=executed_by,
            target_type="EvaluationRun",
            target_id=run.pk,
            description=f"Detector evaluation completed ({run.total_samples} samples, F1={run.f1_score:.2f})",
            metadata={"total_samples": run.total_samples, "f1_score": run.f1_score},
        )
    return run


def export_finetuning_jsonl() -> str:
    """Export only verified DatasetSamples in safe JSONL instruction format (no unverified data)."""
    import json

    samples = DatasetSample.objects.filter(
        verification_status=DatasetSample.VerificationStatus.VERIFIED
    ).order_by("id")
    lines = []
    for sample in samples:
        record = {
            "messages": [
                {
                    "role": "system",
                    "content": "You are AEGIS AI. Classify digital fraud evidence conservatively without requesting credentials.",
                },
                {
                    "role": "user",
                    "content": f"[{sample.input_type}] {sample.safe_text}",
                },
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "label": sample.label,
                            "category": sample.scam_category,
                            "indicators": sample.evidence_indicators,
                        },
                        ensure_ascii=False,
                    ),
                },
            ],
            "metadata": {
                "source": sample.data_source,
                "verified": True,
            },
        }
        lines.append(json.dumps(record, ensure_ascii=False))
    return "\n".join(lines)


def build_threat_graph(user, *, node_type: str = "", query: str = "") -> dict:
    """Build a strictly DB-backed threat relationship graph for the given user.

    Staff users see across all scans; regular users see only their own scans
    plus verified ThreatIndicator records. No synthetic nodes or edges are added.
    """
    from urllib.parse import urlsplit
    from django.urls import reverse
    from apps.scanner.detectors.url import registrable_domain
    from apps.scanner.models import Scan, ScanStatus

    scans_qs = (
        Scan.objects.filter(status=ScanStatus.COMPLETED)
        .select_related("result")
        .prefetch_related("result__evidence_items")
        .order_by("-created_at")
    )
    if not getattr(user, "is_staff", False):
        scans_qs = scans_qs.filter(user=user)
    scans = list(scans_qs[:25])

    verified_indicators = [
        ind
        for ind in ThreatIndicator.objects.filter(
            verification_status=ThreatIndicator.VerificationStatus.VERIFIED
        ).order_by("-last_seen", "-created_at")[:50]
        if ind.is_active
    ]
    ind_by_key = {
        (ind.indicator_type, ind.value_hash): ind
        for ind in verified_indicators
    }

    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, ntype: str, label: str, **meta) -> None:
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "type": ntype,
                "label": label,
                "meta": meta,
            }

    def add_edge(source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key not in seen_edges and source in nodes and target in nodes:
            seen_edges.add(key)
            edges.append({"source": source, "target": target, "relation": relation})

    def ensure_indicator_node(ind: ThreatIndicator) -> str:
        nid = f"ind:{ind.pk}"
        add_node(
            nid,
            "INDICATOR",
            ind.value[:40] + ("..." if len(ind.value) > 40 else ""),
            title=ind.title or ind.get_indicator_type_display(),
            indicator_type=ind.get_indicator_type_display(),
            confidence=round(float(ind.confidence or 0), 2),
            source=ind.get_source_display(),
            value=ind.value,
            last_seen=ind.last_seen.strftime("%Y-%m-%d") if ind.last_seen else "",
        )
        return nid

    for ind in verified_indicators[:12]:
        ensure_indicator_node(ind)

    for scan in scans:
        result = getattr(scan, "result", None)
        if result is None:
            continue
        scan_nid = f"scan:{scan.reference_id}"
        add_node(
            scan_nid,
            "SCAN",
            scan.reference_id,
            scan_type=scan.get_scan_type_display(),
            risk_level=result.risk_level,
            risk_score=result.risk_score,
            preview=(scan.input_preview or "")[:120],
            created_at=scan.created_at.strftime("%Y-%m-%d %H:%M"),
            detail_url=reverse("scanner:result", args=[scan.reference_id]),
        )

        meta = result.metadata or {}
        urls_found = list(meta.get("urls_found") or [])
        for raw_url in urls_found[:5]:
            url_str = str(raw_url).strip()
            if not url_str:
                continue
            url_nid = f"url:{hash_indicator('MALICIOUS_URL', url_str)[:16]}"
            add_node(
                url_nid,
                "URL",
                url_str[:38] + ("..." if len(url_str) > 38 else ""),
                full_value=url_str,
            )
            add_edge(scan_nid, url_nid, "CONTAINS_URL")

            ind = ind_by_key.get(
                (ThreatIndicator.IndicatorType.MALICIOUS_URL, hash_indicator(ThreatIndicator.IndicatorType.MALICIOUS_URL, url_str))
            )
            if ind:
                add_edge(url_nid, ensure_indicator_node(ind), "MATCHES_INDICATOR")

            host = urlsplit(url_str if "://" in url_str else f"http://{url_str}").hostname or ""
            dom = registrable_domain(host) or host
            if dom:
                dom_nid = f"domain:{dom.lower()}"
                add_node(dom_nid, "DOMAIN", dom.lower(), domain=dom.lower())
                add_edge(url_nid, dom_nid, "HOSTS_DOMAIN")
                dom_ind = ind_by_key.get(
                    (ThreatIndicator.IndicatorType.PHISHING_DOMAIN, hash_indicator(ThreatIndicator.IndicatorType.PHISHING_DOMAIN, dom))
                )
                if dom_ind:
                    add_edge(dom_nid, ensure_indicator_node(dom_ind), "MATCHES_INDICATOR")

        direct_dom = str(meta.get("registrable_domain") or meta.get("host") or "").strip().lower()
        if direct_dom and not urls_found:
            dom_nid = f"domain:{direct_dom}"
            add_node(dom_nid, "DOMAIN", direct_dom, domain=direct_dom)
            add_edge(scan_nid, dom_nid, "HOSTS_DOMAIN")

        upi_id = str(meta.get("upi_id") or "").strip().lower()
        if upi_id:
            upi_nid = f"upi:{upi_id}"
            add_node(
                upi_nid,
                "UPI",
                upi_id,
                upi_id=upi_id,
                payee=str(meta.get("upi_payee") or ""),
            )
            add_edge(scan_nid, upi_nid, "USES_UPI")
            upi_ind = ind_by_key.get(
                (ThreatIndicator.IndicatorType.SUSPICIOUS_UPI, hash_indicator(ThreatIndicator.IndicatorType.SUSPICIOUS_UPI, upi_id))
            )
            if upi_ind:
                add_edge(upi_nid, ensure_indicator_node(upi_ind), "MATCHES_INDICATOR")

        for ev in result.evidence_items.all()[:6]:
            cat_code = ev.category
            cat_nid = f"cat:{cat_code}"
            add_node(
                cat_nid,
                "CATEGORY",
                cat_code.replace("_", " ").title(),
                category=cat_code,
                severity=ev.severity,
            )
            add_edge(scan_nid, cat_nid, "RAISED_CATEGORY")

    node_type_clean = (node_type or "").strip().upper()
    query_clean = (query or "").strip().lower()

    if node_type_clean or query_clean:
        matched_ids: set[str] = set()
        for nid, node in nodes.items():
            type_ok = not node_type_clean or node["type"] == node_type_clean
            haystack = f"{node['label']} {node['type']} {node.get('meta', {})}".lower()
            query_ok = not query_clean or query_clean in haystack
            if type_ok and query_ok:
                matched_ids.add(nid)
        keep_ids = set(matched_ids)
        for edge in edges:
            if edge["source"] in matched_ids:
                keep_ids.add(edge["target"])
            elif edge["target"] in matched_ids:
                keep_ids.add(edge["source"])
        nodes = {nid: n for nid, n in nodes.items() if nid in keep_ids}
        edges = [e for e in edges if e["source"] in nodes and e["target"] in nodes]

    type_counts: dict[str, int] = {}
    for n in nodes.values():
        type_counts[n["type"]] = type_counts.get(n["type"], 0) + 1

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "summary": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "node_types": type_counts,
        },
    }
