import os
from datetime import datetime
from typing import List
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from sqlalchemy.orm import Session
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability, Severity
from app.models.report import Report, ReportType
from app.config import settings


SEVERITY_COLORS = {
    "critical": colors.HexColor("#DC2626"),
    "high": colors.HexColor("#EA580C"),
    "medium": colors.HexColor("#CA8A04"),
    "low": colors.HexColor("#16A34A"),
    "info": colors.HexColor("#2563EB"),
}

ISECNET_BLUE = colors.HexColor("#1E3A5F")
ISECNET_LIGHT = colors.HexColor("#EFF6FF")


def generate_report(db: Session, scan_id: str, report_type: ReportType = ReportType.full_vapt) -> Report:
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    os.makedirs(settings.scan_results_dir, exist_ok=True)
    filename = f"isecnet_report_{scan_id[:8]}_{report_type.value}_{datetime.utcnow().strftime('%Y%m%d_%H%M')}.pdf"
    file_path = os.path.join(settings.scan_results_dir, filename)

    _build_pdf(file_path, scan, vulns, report_type)

    summary = f"{len(vulns)} vulnerabilities found. Risk score: {scan.risk_score or 'N/A'}/100."
    report = Report(
        scan_id=scan.id,
        report_type=report_type,
        file_path=file_path,
        title=f"iSecNet EYE Pro — {report_type.value.replace('_', ' ').title()} Report",
        summary=summary,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _build_pdf(path: str, scan: Scan, vulns: List[Vulnerability], report_type: ReportType):
    doc = SimpleDocTemplate(path, pagesize=A4, topMargin=1.5*cm, bottomMargin=1.5*cm,
                             leftMargin=2*cm, rightMargin=2*cm)
    styles = getSampleStyleSheet()
    story = []

    h1 = ParagraphStyle("h1", parent=styles["Heading1"], textColor=ISECNET_BLUE, fontSize=20, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=ISECNET_BLUE, fontSize=14, spaceAfter=4)
    body = ParagraphStyle("body", parent=styles["Normal"], fontSize=9, leading=14)
    label = ParagraphStyle("label", parent=styles["Normal"], fontSize=8, textColor=colors.grey)

    # Cover page
    story.append(Spacer(1, 0.5*inch))
    story.append(Paragraph("iSecNet EYE Pro", ParagraphStyle("cover_title", fontSize=28, textColor=ISECNET_BLUE, alignment=TA_CENTER, spaceAfter=8)))
    story.append(Paragraph(f"{report_type.value.replace('_', ' ').title()} Report", ParagraphStyle("cover_sub", fontSize=16, textColor=colors.grey, alignment=TA_CENTER, spaceAfter=20)))
    story.append(HRFlowable(width="100%", thickness=2, color=ISECNET_BLUE))
    story.append(Spacer(1, 0.3*inch))

    meta = [
        ["Report Date", datetime.utcnow().strftime("%d %B %Y %H:%M UTC")],
        ["Target", str(scan.target.value if scan.target else "N/A")],
        ["Scan ID", str(scan.id)[:16] + "..."],
        ["Risk Score", f"{scan.risk_score or 0:.1f} / 100"],
        ["Total Vulnerabilities", str(len(vulns))],
    ]
    meta_table = Table(meta, colWidths=[3*cm, 12*cm])
    meta_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.grey),
        ("TEXTCOLOR", (1, 0), (1, -1), ISECNET_BLUE),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [ISECNET_LIGHT, colors.white]),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.2*inch))

    # Severity summary table
    counts = {s.value: 0 for s in Severity}
    for v in vulns:
        counts[v.severity.value] += 1

    story.append(Paragraph("Vulnerability Summary", h2))
    sev_data = [["Severity", "Count", "Status"]]
    for sev in ["critical", "high", "medium", "low", "info"]:
        sev_data.append([sev.upper(), str(counts.get(sev, 0)), "Requires Immediate Action" if sev in ("critical", "high") else "Plan Remediation"])
    sev_table = Table(sev_data, colWidths=[4*cm, 3*cm, 8*cm])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), ISECNET_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ISECNET_LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(sev_table)
    story.append(PageBreak())

    # Vulnerability details
    story.append(Paragraph("Vulnerability Details", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=ISECNET_BLUE))
    story.append(Spacer(1, 0.1*inch))

    for i, vuln in enumerate(sorted(vulns, key=lambda v: ["critical","high","medium","low","info"].index(v.severity.value))):
        sev_color = SEVERITY_COLORS.get(vuln.severity.value, colors.grey)
        story.append(Paragraph(f"{i+1}. {vuln.title}", ParagraphStyle("vuln_title", fontSize=11, textColor=ISECNET_BLUE, fontName="Helvetica-Bold", spaceAfter=2)))

        detail_data = [
            ["Severity", vuln.severity.value.upper(), "CVSS Score", f"{vuln.cvss_score or 'N/A'}"],
            ["Engine", vuln.source_engine, "CVE", vuln.cve_id or "N/A"],
            ["Affected Host", vuln.affected_host or "N/A", "Port", vuln.affected_port or "N/A"],
            ["Compliance", vuln.compliance_tags or "N/A", "Status", vuln.status.value],
        ]
        dt = Table(detail_data, colWidths=[3*cm, 5.5*cm, 3*cm, 4.5*cm])
        dt.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.grey),
            ("TEXTCOLOR", (2, 0), (2, -1), colors.grey),
            ("FONTNAME", (1, 0), (1, -1), "Helvetica-Bold"),
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [ISECNET_LIGHT, colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(dt)

        if vuln.description:
            story.append(Spacer(1, 4))
            story.append(Paragraph("<b>Description:</b>", label))
            story.append(Paragraph(vuln.description[:400], body))

        fix_text = vuln.ai_fix or vuln.remediation or "Apply vendor security patches and follow security best practices."
        story.append(Paragraph("<b>Recommended Fix:</b>", label))
        story.append(Paragraph(fix_text[:500], body))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.lightgrey, spaceAfter=6))
        story.append(Spacer(1, 0.1*inch))

    # Footer note
    story.append(PageBreak())
    story.append(Paragraph("Compliance Coverage", h1))
    story.append(Paragraph(
        "This report provides evidence for the following Indian regulatory frameworks: "
        "RBI IT Framework, SEBI CSCRF, DPDP Act 2023, IRDAI Cyber Security Guidelines.",
        body
    ))
    story.append(Spacer(1, 0.5*inch))
    story.append(Paragraph(
        "iSecNet Solutions Private Limited | ISO 27001:2022 Certified | DPIIT Recognised | Warangal, Telangana",
        ParagraphStyle("footer", fontSize=8, textColor=colors.grey, alignment=TA_CENTER)
    ))

    doc.build(story)
