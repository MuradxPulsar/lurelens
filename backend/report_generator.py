"""Forensic PDF (ReportLab) and JSON IOC Report Generator for LureLens by CaspCore."""

from __future__ import annotations

import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


VERDICT_COLORS = {
    "CRITICAL": colors.HexColor("#EF4444"),
    "HIGH RISK": colors.HexColor("#F59E0B"),
    "SUSPICIOUS": colors.HexColor("#0284C7"),
    "CLEAN": colors.HexColor("#10B981"),
}


def generate_json_report(scan_record: dict[str, Any]) -> dict[str, Any]:
    """Build structured JSON IOC & forensic telemetry export."""
    result = scan_record.get("result", {})
    return {
        "platform": "LureLens by CaspCore",
        "report_version": "1.0",
        "case_id": scan_record["case_id"],
        "scan_id": scan_record["scan_id"],
        "generated_at": scan_record["created_at"],
        "module": scan_record["module"],
        "input_summary": scan_record["input_summary"],
        "risk_score": scan_record["risk_score"],
        "verdict": scan_record["verdict"],
        "integrity_sha256": scan_record["integrity_sha256"],
        "iocs": result.get("iocs", {"urls": [], "domains": [], "ips": [], "hashes": []}),
        "mitre_techniques": result.get("mitre_techniques", []),
        "findings": result.get("findings", []),
        "playbook": result.get("playbook", {}),
        "analysis": result,
    }


def generate_pdf_report(scan_record: dict[str, Any]) -> bytes:
    """Render formal CaspCore Forensic Threat Report PDF via pure-Python ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"LureLens Forensic Report - {scan_record['case_id']}",
        author="LureLens by CaspCore",
    )

    styles = getSampleStyleSheet()
    style_title = ParagraphStyle(
        "CaspTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        textColor=colors.white,
        leading=18,
    )
    style_subtitle = ParagraphStyle(
        "CaspSub",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        textColor=colors.HexColor("#93C5FD"),
        leading=11,
    )
    style_h2 = ParagraphStyle(
        "CaspH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=10.5,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=10,
        spaceAfter=4,
    )
    style_body = ParagraphStyle(
        "CaspBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        textColor=colors.HexColor("#1E293B"),
        leading=11.5,
    )
    style_mono = ParagraphStyle(
        "CaspMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        textColor=colors.HexColor("#0F172A"),
        leading=10,
    )

    result = scan_record.get("result", {})
    verdict = str(scan_record.get("verdict", "CLEAN"))
    verdict_color = VERDICT_COLORS.get(verdict, colors.HexColor("#38BDF8"))

    story: list[Any] = []

    # 1. Formal CaspCore / LureLens Dark Header Banner
    banner_data = [
        [
            Paragraph("CASPCORE // LURELENS FORENSIC THREAT REPORT", style_title),
            Paragraph(f"VERDICT: {escape(verdict)} ({scan_record['risk_score']}/100)", ParagraphStyle(
                "VerdictBadge",
                parent=styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=10,
                textColor=verdict_color,
                alignment=2,
            )),
        ],
        [
            Paragraph("Human-Layer Threat & Social Engineering Defense Workbench", style_subtitle),
            Paragraph(f"CASE ID: {escape(scan_record['case_id'])}", ParagraphStyle(
                "CaseMeta",
                parent=styles["Normal"],
                fontName="Courier-Bold",
                fontSize=8.5,
                textColor=colors.HexColor("#E2E8F0"),
                alignment=2,
            )),
        ],
    ]
    banner_table = Table(banner_data, colWidths=[115 * mm, 63 * mm])
    banner_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#070A0F")),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 1), (-1, 1), 2, colors.HexColor("#2563EB")),
    ]))
    story.append(banner_table)
    story.append(Spacer(1, 8))

    # 2. Case Integrity & Metadata Table
    meta_rows = [
        ["Case Identifier", scan_record["case_id"], "Analysis Module", scan_record["module"].upper()],
        ["Timestamp (UTC)", scan_record["created_at"], "Risk Score", f"{scan_record['risk_score']} / 100 ({verdict})"],
        ["Target Summary", Paragraph(escape(scan_record["input_summary"]), style_body), "SHA-256 Integrity", Paragraph(escape(scan_record["integrity_sha256"]), style_mono)],
    ]
    meta_table = Table(meta_rows, colWidths=[32 * mm, 57 * mm, 32 * mm, 57 * mm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta_table)

    # 3. Indicators of Compromise (IOCs)
    story.append(Paragraph("1. Indicators of Compromise (IOCs)", style_h2))
    iocs = result.get("iocs", {})
    ioc_rows = [
        ["Type", "Observed Indicators"],
        ["Domains", Paragraph(escape(", ".join(iocs.get("domains", [])) or "None observed"), style_mono)],
        ["URLs", Paragraph(escape(", ".join(iocs.get("urls", [])) or "None observed"), style_mono)],
        ["IP Addresses", Paragraph(escape(", ".join(iocs.get("ips", [])) or "None observed"), style_mono)],
        ["SHA-256 Hashes", Paragraph(escape(", ".join(iocs.get("hashes", [])) or "None observed"), style_mono)],
    ]
    ioc_table = Table(ioc_rows, colWidths=[35 * mm, 143 * mm])
    ioc_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D121B")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(ioc_table)

    # 4. Deterministic Findings
    story.append(Paragraph("2. Forensic & Behavioral Findings", style_h2))
    findings = result.get("findings", [])
    if findings:
        f_rows: list[Any] = [["Severity", "Category", "Finding & Technical Evidence"]]
        for f in findings[:25]:
            f_rows.append([
                Paragraph(f"<b>{escape(str(f.get('severity', 'INFO')))}</b>", style_body),
                Paragraph(escape(str(f.get("category", ""))), style_mono),
                Paragraph(f"<b>{escape(str(f.get('title', '')))}</b><br/>{escape(str(f.get('detail', '')))}", style_body),
            ])
        f_table = Table(f_rows, colWidths=[22 * mm, 36 * mm, 120 * mm], repeatRows=1)
        f_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D121B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(f_table)
    else:
        story.append(Paragraph("No malicious or anomalous indicators detected during deterministic triage.", style_body))

    # 5. MITRE ATT&CK Mapping
    story.append(Paragraph("3. MITRE ATT&CK Technique Mapping", style_h2))
    mitre = result.get("mitre_techniques", [])
    if mitre:
        m_rows: list[Any] = [["ID", "Tactic", "Technique & Relevance"]]
        for m in mitre:
            m_rows.append([
                Paragraph(f"<b>{escape(m['id'])}</b>", style_mono),
                Paragraph(escape(m["tactic"]), style_body),
                Paragraph(f"<b>{escape(m['name'])}</b><br/>{escape(m['description'])}", style_body),
            ])
        m_table = Table(m_rows, colWidths=[24 * mm, 38 * mm, 116 * mm], repeatRows=1)
        m_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D121B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(m_table)
    else:
        story.append(Paragraph("No MITRE ATT&CK adversarial techniques mapped.", style_body))

    # 6. Countermeasure Playbook
    story.append(Paragraph("4. Prevention & Countermeasure Playbook", style_h2))
    playbook = result.get("playbook", {})
    pb_rows: list[Any] = [["Pillar", "Priority", "Recommended Countermeasure"]]
    pillar_labels = {
        "email_auth": "Email Auth",
        "identity_mfa": "Identity / MFA",
        "technical_iocs": "Technical IOCs",
        "human_verification": "Human Verification",
    }
    for pillar_key, items in playbook.items():
        for item in items:
            pb_rows.append([
                Paragraph(escape(pillar_labels.get(pillar_key, pillar_key)), style_body),
                Paragraph(f"<b>{escape(item.get('priority', 'P2'))}</b>", style_mono),
                Paragraph(f"<b>{escape(item.get('action', ''))}</b><br/>{escape(item.get('detail', ''))}", style_body),
            ])
    if len(pb_rows) > 1:
        pb_table = Table(pb_rows, colWidths=[32 * mm, 18 * mm, 128 * mm], repeatRows=1)
        pb_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D121B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(pb_table)

    story.append(Spacer(1, 10))
    story.append(Paragraph(
        f"Generated locally by LureLens by CaspCore. Evidence integrity SHA-256: {escape(scan_record['integrity_sha256'])}",
        style_mono,
    ))

    doc.build(story)
    return buffer.getvalue()


def generate_dashboard_pdf(analytics: dict[str, Any], recent_scans: list[dict[str, Any]]) -> bytes:
    """Render an executive SOC Dashboard Summary PDF via ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="LureLens Executive Threat Dashboard Report",
        author="LureLens by CaspCore",
    )
    styles = getSampleStyleSheet()
    style_title = ParagraphStyle("DashTitle", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=14, textColor=colors.white)
    style_h2 = ParagraphStyle("DashH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, spaceBefore=10, spaceAfter=4)
    style_body = ParagraphStyle("DashBody", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, leading=11.5)

    story: list[Any] = []
    hdr = Table([[Paragraph("LURELENS BY CASPCORE — ORGANIZATION THREAT SUMMARY", style_title)]], colWidths=[178 * mm])
    hdr.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0B0E14")),
        ("PADDING", (0, 0), (-1, -1), 10),
        ("LINEBELOW", (0, 0), (-1, -1), 2, colors.HexColor("#3B82F6")),
    ]))
    story.append(hdr)
    story.append(Spacer(1, 8))

    kpi_table = Table([
        ["Total Cases", "Flagged Threats", "Critical", "Mean Risk Score"],
        [
            str(analytics.get("total_scans", 0)),
            str(analytics.get("flagged_count", 0)),
            str(analytics.get("critical_count", 0)),
            str(analytics.get("avg_risk_score", 0.0)),
        ],
    ], colWidths=[44 * mm, 45 * mm, 44 * mm, 45 * mm])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#11151C")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(kpi_table)

    story.append(Paragraph("Department Breakdown", style_h2))
    depts = analytics.get("department_breakdown", [])
    if depts:
        d_rows = [["Department", "Total Cases", "Flagged", "Mean Risk"]]
        for d in depts:
            d_rows.append([d["department"], str(d["cases"]), str(d["flagged"]), str(d["avg_risk"])])
        dt = Table(d_rows, colWidths=[68 * mm, 36 * mm, 36 * mm, 38 * mm])
        dt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#11151C")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(dt)
    else:
        story.append(Paragraph("No department data recorded.", style_body))

    story.append(Paragraph("Recent Cases", style_h2))
    if recent_scans:
        r_rows: list[Any] = [["Case ID", "Module", "Verdict", "Score", "Summary"]]
        for s in recent_scans[:15]:
            r_rows.append([
                s["case_id"],
                s["module"],
                s["verdict"],
                str(s["risk_score"]),
                Paragraph(escape(str(s["input_summary"])[:120]), style_body),
            ])
        rt = Table(r_rows, colWidths=[30 * mm, 24 * mm, 24 * mm, 16 * mm, 84 * mm], repeatRows=1)
        rt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#11151C")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(rt)

    doc.build(story)
    return buffer.getvalue()
