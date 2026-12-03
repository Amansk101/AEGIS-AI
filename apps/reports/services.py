"""Report rendering services: HTML, Print, PDF (ReportLab), CSV (formula-safe), and JSON.

Every report restates the same limitation: the score expresses *likelihood based
on the evidence supplied*. No report claims certification or measured accuracy.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from xml.sax.saxutils import escape as xml_escape

from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.risk_engine.constants import IndicatorCategory, RiskLevel, ScanType
from apps.scanner.models import Scan

logger = logging.getLogger("aegis.reports")

REPORT_DISCLAIMER = _(
    "AEGIS AI reports represent a likelihood assessment derived from the evidence supplied "
    "at the time of analysis. They are decision-support information, not a legal finding, "
    "certification or guarantee. False positives and false negatives are possible. Always "
    "verify a request through an official channel you already trust, and never share an OTP, "
    "PIN, password or CVV with anyone."
)

RISK_GUIDANCE = {
    RiskLevel.CRITICAL: _("Treat this as an active fraud attempt. Do not act on it and report it."),
    RiskLevel.HIGH: _("Strong fraud indicators were found. Treat it as hostile until proven otherwise."),
    RiskLevel.MEDIUM: _("Several warning signs are present. Verify independently before acting."),
    RiskLevel.LOW: _("No significant fraud indicators were found in the supplied evidence."),
    RiskLevel.NEEDS_REVIEW: _("The evidence was insufficient for a verdict. Treat the request with caution."),
}

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe_cell(value) -> str:
    """Neutralize spreadsheet formula injection in CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _xml_safe(value: str, limit: int = 2500) -> str:
    return xml_escape((value or "")[:limit]).replace("\n", "<br/>")


class PdfUnavailable(Exception):
    """Raised when no PDF renderer is installed in this deployment."""


def build_report_context(scan: Scan) -> dict:
    """Assemble everything the HTML/print/PDF/CSV/JSON renderers need."""
    result = getattr(scan, "result", None)
    indicators = list(result.indicators or []) if result else []
    evidence = list(result.evidence_items.all()) if result else []
    meta = dict(result.metadata or {}) if result else {}
    threat_intel_matches = [
        item for item in evidence if item.category == IndicatorCategory.EXTERNAL_REPUTATION_HIT
    ]
    return {
        "scan": scan,
        "result": result,
        "indicators": indicators,
        "evidence": evidence,
        "threat_intel_matches": threat_intel_matches,
        "recommendations": list(result.recommendations or []) if result else [],
        "limitations": list(result.limitations or []) if result else [],
        "ai_narrative": result.ai_narrative if result else "",
        "rogue_trace": meta.get("rogue_trace"),
        "url_breakdown": meta.get("url_breakdown"),
        "upi_breakdown": {
            k: meta[k]
            for k in ("upi_id", "upi_handle", "upi_provider", "upi_payee", "upi_payee_name", "upi_amount", "upi_note")
            if meta.get(k)
        },
        "qr_payload": meta.get("qr_payload", ""),
        "metadata": meta,
        "risk_level": result.risk_level if result else RiskLevel.NEEDS_REVIEW,
        "risk_level_display": str(result.get_risk_level_display()) if result else str(_("Needs Review")),
        "risk_score": result.risk_score if result else 0,
        "confidence_percent": result.confidence_percent if result else 0,
        "summary": result.summary if result else "",
        "explanation": result.explanation if result else "",
        "guidance": str(RISK_GUIDANCE.get(
            result.risk_level if result else RiskLevel.NEEDS_REVIEW, ""
        )),
        "scan_type_display": str(dict(ScanType.choices).get(scan.scan_type, scan.scan_type)),
        "disclaimer": str(REPORT_DISCLAIMER),
        "generated_at": timezone.now(),
        "engine_version": scan.engine_version,
        "severity_order": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
    }


# --------------------------------------------------------------------------- #
# JSON Export
# --------------------------------------------------------------------------- #
def build_json(scan: Scan) -> bytes:
    """Return a clean, structured JSON export of the scan report."""
    ctx = build_report_context(scan)
    result = ctx["result"]
    payload = {
        "report_id": scan.reference_id,
        "generated_at": ctx["generated_at"].isoformat(),
        "platform": "AEGIS AI — DETECT. DEFEND. PROTECT.",
        "scan": {
            "reference_id": scan.reference_id,
            "scan_type": scan.scan_type,
            "scan_type_display": ctx["scan_type_display"],
            "label": scan.label,
            "status": scan.status,
            "input_preview_masked": scan.input_preview,
            "input_hash": scan.input_hash,
            "engine_version": scan.engine_version,
            "created_at": scan.created_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        "assessment": {
            "risk_level": ctx["risk_level"],
            "risk_level_display": ctx["risk_level_display"],
            "risk_score": ctx["risk_score"],
            "confidence": round(result.confidence, 4) if result else 0.0,
            "confidence_percent": ctx["confidence_percent"],
            "summary": ctx["summary"],
            "guidance": ctx["guidance"],
            "explanation": ctx["explanation"],
            "ai_narrative": ctx["ai_narrative"],
        },
        "indicators": ctx["indicators"],
        "evidence": [
            {
                "key": item.key,
                "category": item.category,
                "label": item.label,
                "description": item.description,
                "severity": item.severity,
                "weight": item.weight,
                "confidence": round(item.confidence, 3),
                "source": item.source,
                "snippet_masked": item.snippet,
            }
            for item in ctx["evidence"]
        ],
        "recommendations": ctx["recommendations"],
        "limitations": ctx["limitations"],
        "rogue_trace": ctx["rogue_trace"],
        "metadata": {
            k: v for k, v in ctx["metadata"].items() if k != "rogue_trace"
        },
        "disclaimer": ctx["disclaimer"],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")


# --------------------------------------------------------------------------- #
# CSV Export (formula-injection safe)
# --------------------------------------------------------------------------- #
def build_csv(scan: Scan) -> bytes:
    """Return a formula-injection-safe CSV export of the scan report."""
    ctx = build_report_context(scan)
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    def _row(cells):
        writer.writerow([csv_safe_cell(cell) for cell in cells])

    _row(["Section", "Field / Key", "Severity / Type", "Weight / Value", "Detail / Masked Snippet"])
    _row(["Summary", "Report Reference", "META", scan.reference_id, ctx["scan_type_display"]])
    _row(["Summary", "Generated At", "META", timezone.localtime(ctx["generated_at"]).strftime("%Y-%m-%d %H:%M:%S"), ctx["engine_version"]])
    _row(["Summary", "Risk Level", ctx["risk_level"], f"{ctx['risk_score']}/100", f"Confidence {ctx['confidence_percent']}%"])
    _row(["Summary", "Executive Summary", "INFO", "", ctx["summary"] or ctx["guidance"]])
    _row(["Summary", "Masked Input Preview", "MASKED", "", scan.input_preview])
    if ctx["ai_narrative"]:
        _row(["Summary", "AI Explanation", "AI", "", ctx["ai_narrative"]])

    for ind in ctx["indicators"]:
        _row([
            "Indicator",
            ind.get("label") or ind.get("category_label", ""),
            ind.get("severity", ""),
            ind.get("category", ""),
            ind.get("detail", ""),
        ])

    for item in ctx["evidence"]:
        _row([
            "Evidence",
            item.label,
            item.severity,
            f"+{item.weight} ({item.get_source_display()})",
            f"{item.description} | {item.snippet}".strip(" |"),
        ])

    for idx, action in enumerate(ctx["recommendations"], start=1):
        _row(["Recommendation", f"Action {idx}", "GUIDANCE", "", action])

    for idx, lim in enumerate(ctx["limitations"], start=1):
        _row(["Limitation", f"Limitation {idx}", "INFO", "", lim])

    _row(["Disclaimer", "Notice", "LEGAL", "", ctx["disclaimer"]])
    return buffer.getvalue().encode("utf-8-sig")


# --------------------------------------------------------------------------- #
# PDF (ReportLab — clean light/white document with Navy & Cyan accents)
# --------------------------------------------------------------------------- #
def build_pdf(scan: Scan) -> bytes:
    """Render a branded multi-page security report as PDF bytes using ReportLab."""
    try:
        from reportlab.graphics.shapes import Drawing, Polygon, Rect, String
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:  # pragma: no cover - depends on deployment
        raise PdfUnavailable("ReportLab is not installed.") from exc

    ctx = build_report_context(scan)
    buffer = io.BytesIO()

    navy = colors.HexColor("#080D1A")
    slate_dark = colors.HexColor("#1E293B")
    slate_muted = colors.HexColor("#475569")
    cyan = colors.HexColor("#00D4FF")
    cyan_dark = colors.HexColor("#0284C7")
    border_light = colors.HexColor("#CBD5E1")
    surface_light = colors.HexColor("#F8FAFC")

    risk_color_map = {
        RiskLevel.LOW: colors.HexColor("#16A34A"),
        RiskLevel.MEDIUM: colors.HexColor("#D97706"),
        RiskLevel.HIGH: colors.HexColor("#EA580C"),
        RiskLevel.CRITICAL: colors.HexColor("#DC2626"),
        RiskLevel.NEEDS_REVIEW: colors.HexColor("#64748B"),
    }
    risk_color = risk_color_map.get(ctx["risk_level"], slate_dark)

    def _draw_chrome(canvas, doc):
        canvas.saveState()
        w, h = A4
        # Top accent line
        canvas.setFillColor(navy)
        canvas.rect(0, h - 10 * mm, w, 10 * mm, fill=1, stroke=0)
        canvas.setFillColor(cyan)
        canvas.rect(0, h - 10.7 * mm, w, 0.7 * mm, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 8.5)
        canvas.drawString(18 * mm, h - 6.8 * mm, "AEGIS AI  |  INTELLIGENT DIGITAL PROTECTION PLATFORM")
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(w - 18 * mm, h - 6.8 * mm, f"REF: {scan.reference_id}")

        # Bottom footer with page number
        canvas.setStrokeColor(border_light)
        canvas.line(18 * mm, 13 * mm, w - 18 * mm, 13 * mm)
        canvas.setFillColor(slate_muted)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(18 * mm, 8.5 * mm, "DETECT. DEFEND. PROTECT. · Evidence-based decision support")
        canvas.drawRightString(w - 18 * mm, 8.5 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"AEGIS AI Report {scan.reference_id}",
        author="AEGIS AI",
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontSize=24, leading=28, textColor=navy, spaceAfter=4))
    styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontSize=10, textColor=cyan_dark, spaceAfter=14))
    styles.add(ParagraphStyle(name="SectionH2", parent=styles["Heading2"], fontSize=12, leading=15, textColor=navy, spaceBefore=12, spaceAfter=5))
    styles.add(ParagraphStyle(name="Body", parent=styles["BodyText"], fontSize=9.5, leading=13.5, textColor=slate_dark))
    styles.add(ParagraphStyle(name="CellBody", parent=styles["BodyText"], fontSize=8.3, leading=11.5, textColor=slate_dark))
    styles.add(ParagraphStyle(name="SmallMuted", parent=styles["BodyText"], fontSize=8, leading=11, textColor=slate_muted))
    styles.add(ParagraphStyle(name="MonoBox", parent=styles["BodyText"], fontName="Courier", fontSize=8, leading=11, textColor=navy))

    # Vector AEGIS Shield Logo + Cover Banner
    logo = Drawing(174 * mm, 24 * mm)
    logo.add(Rect(0, 0, 174 * mm, 24 * mm, fillColor=navy, strokeColor=cyan, strokeWidth=1.2, rx=4, ry=4))
    # Shield polygon
    logo.add(
        Polygon(
            [14, 52, 26, 58, 38, 52, 38, 34, 26, 22, 14, 34],
            fillColor=colors.HexColor("#172033"),
            strokeColor=cyan,
            strokeWidth=1.6,
        )
    )
    logo.add(String(22, 34, "A", fontName="Helvetica-Bold", fontSize=14, fillColor=colors.white))
    logo.add(String(50, 42, "AEGIS AI SECURITY ASSESSMENT REPORT", fontName="Helvetica-Bold", fontSize=13, fillColor=colors.white))
    logo.add(String(50, 26, f"DETECT. DEFEND. PROTECT.   |   Reference {scan.reference_id}", fontName="Helvetica", fontSize=8.5, fillColor=cyan))

    # Visual Score Gauge Bar Drawing
    score_val = max(0, min(100, int(ctx["risk_score"])))
    gauge = Drawing(174 * mm, 16 * mm)
    gauge.add(Rect(0, 14, 174 * mm, 10, fillColor=colors.HexColor("#E2E8F0"), strokeColor=None, rx=5, ry=5))
    fill_w = max(2 * mm, (174 * mm) * (score_val / 100.0)) if score_val > 0 else 0
    if fill_w:
        gauge.add(Rect(0, 14, fill_w, 10, fillColor=risk_color, strokeColor=None, rx=5, ry=5))
    gauge.add(
        String(
            0,
            2,
            f"Risk Score: {score_val}/100   |   Verdict: {ctx['risk_level_display'].upper()}   |   Evidence Confidence: {ctx['confidence_percent']}%",
            fontName="Helvetica-Bold",
            fontSize=8.5,
            fillColor=navy,
        )
    )

    story = [
        Spacer(1, 6),
        logo,
        Spacer(1, 14),
        Paragraph("Digital Threat &amp; Fraud Analysis", styles["CoverTitle"]),
        Paragraph(f"Scan Reference: {_xml_safe(scan.reference_id)} · {_xml_safe(ctx['scan_type_display'])}", styles["CoverSub"]),
        gauge,
        Spacer(1, 10),
    ]

    cover_rows = [
        ["Report Reference ID", scan.reference_id],
        ["Scan Module", ctx["scan_type_display"]],
        ["Submitted At", timezone.localtime(scan.created_at).strftime("%d %b %Y, %H:%M %Z")],
        ["Report Generated", timezone.localtime(ctx["generated_at"]).strftime("%d %b %Y, %H:%M %Z")],
        ["Risk Level", ctx["risk_level_display"]],
        ["Risk Score", f"{ctx['risk_score']} / 100"],
        ["Evidence Confidence", f"{ctx['confidence_percent']}%"],
        ["Engine Version", ctx["engine_version"]],
    ]
    cover_table = Table(cover_rows, colWidths=[50 * mm, 124 * mm])
    cover_table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("TEXTCOLOR", (0, 0), (0, -1), slate_muted),
                ("TEXTCOLOR", (1, 0), (1, -1), navy),
                ("BACKGROUND", (0, 0), (-1, -1), surface_light),
                ("GRID", (0, 0), (-1, -1), 0.4, border_light),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story += [
        cover_table,
        Spacer(1, 12),
        Paragraph("Executive Summary", styles["SectionH2"]),
        Paragraph(_xml_safe(ctx["summary"] or ctx["guidance"]), styles["Body"]),
        Spacer(1, 8),
        Paragraph("Risk Guidance", styles["SectionH2"]),
        Paragraph(_xml_safe(ctx["guidance"]), styles["Body"]),
        Spacer(1, 14),
        Paragraph("Security &amp; Legal Disclaimer", styles["SectionH2"]),
        Paragraph(_xml_safe(ctx["disclaimer"]), styles["SmallMuted"]),
        PageBreak(),
    ]

    # Page 2+: Detailed Technical Analysis
    if ctx["explanation"]:
        story += [
            Paragraph("Deterministic Engine Explanation", styles["SectionH2"]),
            Paragraph(_xml_safe(ctx["explanation"]), styles["Body"]),
        ]

    if ctx["ai_narrative"]:
        story += [
            Paragraph("AI-Assisted Explanation (Gemini)", styles["SectionH2"]),
            Paragraph(_xml_safe(ctx["ai_narrative"], 4000), styles["Body"]),
        ]

    if scan.input_preview:
        story += [
            Paragraph("Submitted Content (Masked Preview)", styles["SectionH2"]),
            Paragraph(_xml_safe(scan.input_preview, 1500), styles["MonoBox"]),
        ]

    if ctx["url_breakdown"]:
        ub = ctx["url_breakdown"]
        story += [Paragraph("Scanner-Specific Findings — URL Structure", styles["SectionH2"])]
        ub_rows = [
            ["Scheme", str(ub.get("scheme", "")).upper(), "Host", str(ub.get("host", ""))],
            ["Registrable Domain", str(ub.get("registrable_domain", "")), "TLD", f".{ub.get('tld', '')}"],
            ["Subdomains", str(ub.get("subdomain_count", 0)), "Entropy", str(ub.get("entropy", 0))],
        ]
        ub_table = Table(ub_rows, colWidths=[38 * mm, 49 * mm, 38 * mm, 49 * mm])
        ub_table.setStyle(
            TableStyle(
                [
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                    ("BACKGROUND", (0, 0), (-1, -1), surface_light),
                    ("GRID", (0, 0), (-1, -1), 0.35, border_light),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ub_table)

    if ctx["threat_intel_matches"]:
        story += [Paragraph("Verified Threat Intelligence Matches", styles["SectionH2"])]
        for match in ctx["threat_intel_matches"]:
            story.append(
                Paragraph(
                    f"<b>[{_xml_safe(match.severity)}] {_xml_safe(match.label)}</b> — {_xml_safe(match.description)}",
                    styles["Body"],
                )
            )

    story += [Paragraph("Detected Indicators", styles["SectionH2"])]
    if ctx["indicators"]:
        ind_rows = [["Severity", "Indicator", "Detail"]]
        for ind in ctx["indicators"][:25]:
            ind_rows.append(
                [
                    Paragraph(_xml_safe(ind.get("severity", "")), styles["CellBody"]),
                    Paragraph(_xml_safe(ind.get("label") or ind.get("category_label", "")), styles["CellBody"]),
                    Paragraph(_xml_safe(ind.get("detail", ""), 300), styles["CellBody"]),
                ]
            )
        ind_table = Table(ind_rows, colWidths=[24 * mm, 56 * mm, 94 * mm], repeatRows=1)
        ind_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.35, border_light),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ind_table)
    else:
        story.append(Paragraph("No indicators detected.", styles["Body"]))

    story += [Paragraph("Supporting Evidence Analysis", styles["SectionH2"])]
    if ctx["evidence"]:
        ev_rows = [["Severity", "Weight", "Observation & Masked Snippet"]]
        for item in ctx["evidence"][:40]:
            detail = f"<b>{_xml_safe(item.label)}</b> ({_xml_safe(item.get_source_display())})<br/>{_xml_safe(item.description, 260)}"
            if item.snippet:
                detail += f"<br/><font name='Courier' size='7.5'>{_xml_safe(item.snippet, 160)}</font>"
            ev_rows.append(
                [
                    Paragraph(_xml_safe(item.severity), styles["CellBody"]),
                    Paragraph(f"+{item.weight}", styles["CellBody"]),
                    Paragraph(detail, styles["CellBody"]),
                ]
            )
        ev_table = Table(ev_rows, colWidths=[24 * mm, 18 * mm, 132 * mm], repeatRows=1)
        ev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.35, border_light),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ev_table)
    else:
        story.append(Paragraph("No supporting evidence items recorded.", styles["Body"]))

    if ctx["recommendations"]:
        story += [Paragraph("Actionable Recommendations", styles["SectionH2"])]
        for action in ctx["recommendations"]:
            story.append(Paragraph(f"• {_xml_safe(action)}", styles["Body"]))

    if ctx["limitations"]:
        story += [Paragraph("Analysis Limitations", styles["SectionH2"])]
        for limitation in ctx["limitations"]:
            story.append(Paragraph(f"• {_xml_safe(limitation)}", styles["Body"]))

    story += [Spacer(1, 10), Paragraph(_xml_safe(ctx["disclaimer"]), styles["SmallMuted"])]

    document.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)
    return buffer.getvalue()
