# minioutscan/pci/pci_report.py
"""PCI DSS compliance report PDF generation using ReportLab."""

import io
import logging
from datetime import datetime, timezone
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

from models.pci_finding import PCIFinding, PCIFindingStatus
from models.scan import Scan

logger = logging.getLogger(__name__)

STATUS_COLORS = {
    "PASS":     colors.HexColor("#27ae60"),
    "FAIL":     colors.HexColor("#e74c3c"),
    "WARNING":  colors.HexColor("#f39c12"),
    "DISPUTED": colors.HexColor("#95a5a6"),
}

_HDR_DARK  = colors.HexColor("#2c3e50")
_HDR_LIGHT = colors.HexColor("#ecf0f1")


def _get_fonts():
    """Import font names already registered by pdf_report._init_fonts (or fall back)."""
    try:
        from reporting.pdf_report import _init_fonts, _FONT_REG, _FONT_BOLD
        _init_fonts()
        return _FONT_REG, _FONT_BOLD
    except Exception:
        return "Helvetica", "Helvetica-Bold"


def generate_pci_pdf_report(scan: Scan, findings: List[PCIFinding]) -> bytes:
    font_reg, font_bold = _get_fonts()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=2 * cm, leftMargin=2 * cm,
        topMargin=2 * cm, bottomMargin=2 * cm,
        title=f"Rapport PCI DSS v4.0.1 — Scan {scan.id}",
    )

    elements = []

    title_style = ParagraphStyle("PT", fontName=font_bold, fontSize=22,
                                  textColor=_HDR_DARK, spaceAfter=10)
    sub_style   = ParagraphStyle("PS", fontName=font_reg, fontSize=12,
                                  textColor=colors.HexColor("#7f8c8d"), spaceAfter=6)
    h1          = ParagraphStyle("H1", fontName=font_bold, fontSize=13,
                                  textColor=_HDR_DARK, spaceAfter=6, spaceBefore=10)
    normal      = ParagraphStyle("NR", fontName=font_reg, fontSize=9, leading=12)

    # ── Page de couverture ────────────────────────────────────────────────────
    overall_fail = any(f.status == PCIFindingStatus.FAIL and not f.disputed for f in findings)
    overall_warn = any(f.status == PCIFindingStatus.WARNING for f in findings)
    overall_status = "FAIL" if overall_fail else ("WARNING" if overall_warn else "PASS")
    status_color = STATUS_COLORS.get(overall_status, colors.grey)

    elements.append(Spacer(1, 3 * cm))
    elements.append(Paragraph("MiniOutscan", sub_style))
    elements.append(Paragraph("Rapport de conformité PCI DSS v4.0.1", title_style))
    elements.append(Spacer(1, 0.5 * cm))

    scan_date = scan.finished_at or scan.created_at
    elements.append(Paragraph(
        f"Scan #{scan.id} | Date : {scan_date.strftime('%d/%m/%Y %H:%M UTC') if scan_date else 'N/A'}",
        sub_style))
    elements.append(Paragraph(
        f"Généré le : {datetime.now(timezone.utc).strftime('%d/%m/%Y %H:%M UTC')}",
        sub_style))

    status_style = ParagraphStyle("SS", fontName=font_bold, fontSize=36,
                                   textColor=status_color, spaceAfter=12, spaceBefore=24)
    elements.append(Spacer(1, 1 * cm))
    elements.append(Paragraph(f"Résultat global : {overall_status}", status_style))
    elements.append(PageBreak())

    # ── Résumé exécutif ───────────────────────────────────────────────────────
    elements.append(Paragraph("Résumé exécutif", h1))
    elements.append(Spacer(1, 0.3 * cm))

    total    = len(findings)
    fails    = sum(1 for f in findings if f.status == PCIFindingStatus.FAIL and not f.disputed)
    warnings = sum(1 for f in findings if f.status == PCIFindingStatus.WARNING)
    passes   = sum(1 for f in findings if f.status == PCIFindingStatus.PASS)
    disputed = sum(1 for f in findings if f.disputed)

    summary_data = [
        ["Indicateur",          "Nombre"],
        ["Total des contrôles", str(total)],
        ["FAIL (non conformes)",str(fails)],
        ["WARNING",             str(warnings)],
        ["PASS (conformes)",    str(passes)],
        ["DISPUTED (contestés)",str(disputed)],
        ["Résultat global",     overall_status],
    ]
    sum_tbl = Table(summary_data, colWidths=[10 * cm, 5 * cm])
    sum_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _HDR_DARK),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("FONTNAME",   (0, 0), (-1, 0), font_bold),
        ("FONTNAME",   (0, 1), (-1, -1), font_reg),
        ("FONTSIZE",   (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _HDR_LIGHT]),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN",      (1, 0), (1, -1), "CENTER"),
    ]))
    elements.append(sum_tbl)
    elements.append(Spacer(1, 0.5 * cm))

    # ── Résultats par exigence ────────────────────────────────────────────────
    elements.append(Paragraph("Résultats par exigence PCI DSS", h1))
    elements.append(Spacer(1, 0.3 * cm))

    req_map: dict[str, list[PCIFinding]] = {}
    for f in findings:
        req_map.setdefault(f.requirement_id, []).append(f)

    for req_id in sorted(req_map.keys()):
        req_findings = req_map[req_id]
        req_title = req_findings[0].requirement_title

        req_fail = any(f.status == PCIFindingStatus.FAIL and not f.disputed for f in req_findings)
        req_warn = any(f.status == PCIFindingStatus.WARNING for f in req_findings)
        req_status = "FAIL" if req_fail else ("WARNING" if req_warn else "PASS")
        req_color = STATUS_COLORS.get(req_status, colors.grey)

        req_style = ParagraphStyle(f"R{req_id}", fontName=font_bold, fontSize=10,
                                    textColor=req_color, spaceAfter=4, spaceBefore=8)
        elements.append(Paragraph(
            f"Exigence {req_id} : {req_title}  [{req_status}]", req_style))

        table_data = [["Cible", "Port", "Statut", "Preuve"]]
        for f in req_findings:
            status_str = f.status.value if not f.disputed else "DISPUTED"
            table_data.append([
                f.target_host or "N/A",
                str(f.target_port) if f.target_port else "—",
                status_str,
                (f.evidence or "")[:150],
            ])

        req_tbl = Table(table_data, colWidths=[3.5 * cm, 1.5 * cm, 2.5 * cm, 9.5 * cm])
        req_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _HDR_DARK),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("FONTNAME",   (0, 0), (-1, 0), font_bold),
            ("FONTNAME",   (0, 1), (-1, -1), font_reg),
            ("FONTSIZE",   (0, 0), (-1, -1), 7),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _HDR_LIGHT]),
            ("GRID",       (0, 0), (-1, -1), 0.25, colors.grey),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
            ("WORDWRAP",   (3, 1), (3, -1), True),
            ("LEADING",    (0, 0), (-1, -1), 9),
        ]))
        for row_idx, f in enumerate(req_findings, start=1):
            status_str = f.status.value if not f.disputed else "DISPUTED"
            cell_color = STATUS_COLORS.get(status_str, colors.grey)
            req_tbl.setStyle(TableStyle([
                ("BACKGROUND", (2, row_idx), (2, row_idx), cell_color),
                ("TEXTCOLOR",  (2, row_idx), (2, row_idx), colors.white),
                ("FONTNAME",   (2, row_idx), (2, row_idx), font_bold),
            ]))
        elements.append(req_tbl)
        elements.append(Spacer(1, 0.4 * cm))

    # ── Détails des contrôles ─────────────────────────────────────────────────
    elements.append(PageBreak())
    elements.append(Paragraph("Détails des contrôles", h1))

    for f in findings:
        status_str = f.status.value if not f.disputed else "DISPUTED"
        c = STATUS_COLORS.get(status_str, colors.grey)
        detail_style = ParagraphStyle("DS", fontName=font_bold, fontSize=10,
                                       textColor=c, spaceAfter=3, spaceBefore=8)
        elements.append(Paragraph(
            f"[{status_str}] Exigence {f.requirement_id} — {f.requirement_title}",
            detail_style,
        ))
        if f.target_host:
            elements.append(Paragraph(
                f"<b>Cible :</b> {f.target_host}" + (f":{f.target_port}" if f.target_port else ""),
                normal,
            ))
        if f.evidence:
            elements.append(Paragraph(f"<b>Preuve :</b> {f.evidence}", normal))
        if f.recommendation:
            elements.append(Paragraph(f"<b>Recommandation :</b> {f.recommendation}", normal))
        if f.disputed and f.dispute_reason:
            elements.append(Paragraph(
                f"<b>Motif de contestation :</b> {f.dispute_reason} (par {f.dispute_by})",
                normal,
            ))
        elements.append(Spacer(1, 0.3 * cm))

    doc.build(elements)
    buffer.seek(0)
    return buffer.read()
