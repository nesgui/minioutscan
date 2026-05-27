# minioutscan/reporting/pdf_report.py
"""PDF report generation for vulnerability scans using ReportLab."""

import io
import json
import logging
import os
from datetime import datetime, timezone
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

from models.scan import Scan
from models.vulnerability import Vulnerability, VulnSeverity
from models.pci_finding import PCIFinding, PCIFindingStatus

logger = logging.getLogger(__name__)

# ── Polices Unicode ────────────────────────────────────────────────────────────
_FONT_REG  = "Helvetica"
_FONT_BOLD = "Helvetica-Bold"
_FONT_MONO = "Courier"
_FONTS_READY = False

_FONTS_DIR = os.path.join(os.path.dirname(__file__), "fonts")

def _ttf_candidates():
    """Retourne les candidats polices dans l'ordre de priorité."""
    return [
        # 1. Police bundlée dans le projet (disponible dans Docker via COPY . .)
        ("Arial",      os.path.join(_FONTS_DIR, "arial.ttf"),
         "Arial-Bold", os.path.join(_FONTS_DIR, "arialbd.ttf")),
        # 2. Windows système
        ("ArialSys",      "C:/Windows/Fonts/arial.ttf",
         "ArialSys-Bold", "C:/Windows/Fonts/arialbd.ttf"),
        # 3. Linux / Docker (si installé via apt fonts-dejavu-core)
        ("DejaVuSans",    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "DejaVuSans-Bold", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        ("Liberation",    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
         "Liberation-Bold", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ]


def _init_fonts() -> None:
    global _FONT_REG, _FONT_BOLD, _FONTS_READY
    if _FONTS_READY:
        return
    _FONTS_READY = True
    for reg_name, reg_path, bold_name, bold_path in _ttf_candidates():
        if not os.path.isfile(reg_path):
            continue
        try:
            pdfmetrics.registerFont(TTFont(reg_name, reg_path))
            _FONT_REG = reg_name
            if os.path.isfile(bold_path):
                pdfmetrics.registerFont(TTFont(bold_name, bold_path))
                _FONT_BOLD = bold_name
            else:
                _FONT_BOLD = reg_name
            logger.info("PDF: police Unicode chargée → %s / %s", _FONT_REG, _FONT_BOLD)
            return
        except Exception as exc:
            logger.debug("PDF: impossible de charger %s: %s", reg_name, exc)
    logger.warning("PDF: aucune police TTF Unicode trouvée — caractères accentués potentiellement cassés")


# ── Couleurs ───────────────────────────────────────────────────────────────────
SEVERITY_COLORS = {
    VulnSeverity.CRITICAL: colors.HexColor("#c0392b"),
    VulnSeverity.HIGH:     colors.HexColor("#e67e22"),
    VulnSeverity.MEDIUM:   colors.HexColor("#f1c40f"),
    VulnSeverity.LOW:      colors.HexColor("#27ae60"),
    VulnSeverity.INFO:     colors.HexColor("#95a5a6"),
}

PCI_COLORS = {
    PCIFindingStatus.PASS:     colors.HexColor("#27ae60"),
    PCIFindingStatus.FAIL:     colors.HexColor("#e74c3c"),
    PCIFindingStatus.WARNING:  colors.HexColor("#f39c12"),
    PCIFindingStatus.DISPUTED: colors.HexColor("#95a5a6"),
}

SEV_FINDING_COLORS = {
    "CRITICAL": colors.HexColor("#c0392b"),
    "HIGH":     colors.HexColor("#e67e22"),
    "MEDIUM":   colors.HexColor("#f1c40f"),
    "LOW":      colors.HexColor("#27ae60"),
    "INFO":     colors.HexColor("#95a5a6"),
}

_HDR_DARK  = colors.HexColor("#2c3e50")
_HDR_LIGHT = colors.HexColor("#ecf0f1")
_HDR_WHITE = colors.white


# ── Styles de tableaux ─────────────────────────────────────────────────────────
def _std_table_style() -> TableStyle:
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _HDR_DARK),
        ("TEXTCOLOR",  (0, 0), (-1, 0), _HDR_WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), _FONT_BOLD),
        ("FONTNAME",   (0, 1), (-1, -1), _FONT_REG),
        ("FONTSIZE",   (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _HDR_LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("WORDWRAP", (0, 0), (-1, -1), True),
        ("LEADING",  (0, 0), (-1, -1), 9),
    ])


def _info_table(rows: list) -> Table:
    tbl = Table(rows, colWidths=[5 * cm, 12 * cm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), _HDR_LIGHT),
        ("FONTNAME",   (0, 0), (0, -1), _FONT_BOLD),
        ("FONTNAME",   (1, 0), (1, -1), _FONT_REG),
        ("FONTSIZE",   (0, 0), (-1, -1), 8),
        ("LEADING",    (0, 0), (-1, -1), 10),
        ("GRID",       (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
        ("WORDWRAP",   (0, 0), (-1, -1), True),
    ]))
    return tbl


# ── Section agent ──────────────────────────────────────────────────────────────
def _build_agent_elements(elements, styles, h1, payload: dict) -> None:
    grey_italic = ParagraphStyle("gi", fontName=_FONT_REG, fontSize=8,
                                 textColor=colors.grey, leading=10)
    body_sm     = ParagraphStyle("bsm", fontName=_FONT_REG, fontSize=8, leading=10)

    # Informations du poste
    elements.append(Paragraph("Informations du poste", h1))
    elements.append(Spacer(1, 0.2 * cm))
    ips = payload.get("ip_addresses") or []
    elements.append(_info_table([
        ["Poste (hostname)",        payload.get("hostname") or "—"],
        ["Système d'exploitation",  payload.get("os") or "—"],
        ["Version OS",              payload.get("os_version") or "—"],
        ["Architecture",            payload.get("machine") or "—"],
        ["Adresses IP",             ", ".join(str(i) for i in ips) if ips else "—"],
        ["Date de collecte",        payload.get("collection_time") or "—"],
    ]))
    elements.append(Spacer(1, 0.5 * cm))

    # Ports TCP
    ports = sorted(payload.get("tcp_listen_ports") or [])
    elements.append(Paragraph(f"Ports TCP en écoute ({len(ports)})", h1))
    elements.append(Spacer(1, 0.2 * cm))
    if ports:
        elements.append(Paragraph("  ".join(str(p) for p in ports), body_sm))
    else:
        elements.append(Paragraph("Aucun port détecté.", grey_italic))
    elements.append(Spacer(1, 0.5 * cm))

    # Correctifs installés
    patches = payload.get("missing_patches") or []
    elements.append(Paragraph(f"Correctifs installés ({len(patches)})", h1))
    elements.append(Spacer(1, 0.2 * cm))
    if patches:
        data = [["KB / Identifiant", "Description", "Date d'installation"]]
        for p in patches:
            data.append([
                str(p.get("kb_id") or "—"),
                str(p.get("description") or "—")[:100],
                str(p.get("installed_on") or "—"),
            ])
        tbl = Table(data, colWidths=[3 * cm, 10.5 * cm, 3.5 * cm], repeatRows=1)
        tbl.setStyle(_std_table_style())
        elements.append(tbl)
    else:
        elements.append(Paragraph("Aucun correctif détecté.", grey_italic))
    elements.append(Spacer(1, 0.5 * cm))

    # Mises à jour récentes
    recent = payload.get("recent_system_updates") or []
    if recent:
        elements.append(Paragraph(f"Mises à jour récentes ({len(recent)})", h1))
        elements.append(Spacer(1, 0.2 * cm))
        for line in recent:
            elements.append(Paragraph(f"• {line}", body_sm))
        elements.append(Spacer(1, 0.5 * cm))

    # Logiciels installés (nouvelle page car potentiellement très long)
    software = payload.get("installed_software") or []
    elements.append(PageBreak())
    elements.append(Paragraph(f"Logiciels installés ({len(software)})", h1))
    elements.append(Spacer(1, 0.2 * cm))
    if software:
        data = [["Nom du logiciel", "Version"]]
        for s in software:
            data.append([
                str(s.get("name") or "—")[:90],
                str(s.get("version") or "—"),
            ])
        tbl = Table(data, colWidths=[13 * cm, 4 * cm], repeatRows=1)
        tbl.setStyle(_std_table_style())
        elements.append(tbl)
    else:
        elements.append(Paragraph("Aucun logiciel détecté.", grey_italic))
    elements.append(Spacer(1, 0.5 * cm))

    # Services actifs
    services = payload.get("active_services") or []
    if services:
        elements.append(Paragraph(f"Services actifs ({len(services)})", h1))
        elements.append(Spacer(1, 0.2 * cm))
        data = [["Service"]]
        for svc in services:
            data.append([str(svc)])
        tbl = Table(data, colWidths=[17 * cm], repeatRows=1)
        tbl.setStyle(_std_table_style())
        elements.append(tbl)
        elements.append(Spacer(1, 0.5 * cm))

    # Comptes locaux
    accounts = payload.get("local_accounts") or []
    if accounts:
        elements.append(Paragraph(f"Comptes locaux ({len(accounts)})", h1))
        elements.append(Spacer(1, 0.2 * cm))
        data = [["Compte"]]
        for acc in accounts:
            data.append([str(acc)])
        tbl = Table(data, colWidths=[17 * cm], repeatRows=1)
        tbl.setStyle(_std_table_style())
        elements.append(tbl)
        elements.append(Spacer(1, 0.5 * cm))

    # Contrôles de conformité
    findings = payload.get("compliance_findings") or []
    elements.append(Paragraph(f"Contrôles de conformité ({len(findings)})", h1))
    elements.append(Spacer(1, 0.2 * cm))
    if findings:
        data = [["Titre", "Catégorie", "Sév.", "Description"]]
        for f in findings:
            sev = str(f.get("severity") or "INFO").upper()
            data.append([
                str(f.get("title") or "—")[:60],
                str(f.get("category") or "—"),
                sev,
                str(f.get("description") or "—")[:120],
            ])
        tbl = Table(data, colWidths=[5.5 * cm, 3 * cm, 1.5 * cm, 7 * cm], repeatRows=1)
        tbl.setStyle(_std_table_style())
        for row_idx, f in enumerate(findings, start=1):
            sev = str(f.get("severity") or "INFO").upper()
            cell_color = SEV_FINDING_COLORS.get(sev, colors.grey)
            tbl.setStyle(TableStyle([
                ("BACKGROUND", (2, row_idx), (2, row_idx), cell_color),
                ("TEXTCOLOR",  (2, row_idx), (2, row_idx), colors.white),
                ("FONTNAME",   (2, row_idx), (2, row_idx), _FONT_BOLD),
            ]))
        elements.append(tbl)
    else:
        elements.append(Paragraph("Aucun écart de conformité détecté.", grey_italic))
    elements.append(Spacer(1, 0.5 * cm))


# ── Générateur principal ───────────────────────────────────────────────────────
def generate_scan_pdf_report(
    scan: Scan,
    vulnerabilities: List[Vulnerability],
) -> bytes:
    _init_fonts()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=2 * cm, leftMargin=2 * cm,
        topMargin=2 * cm, bottomMargin=2 * cm,
        title=f"Rapport MiniOutscan — Scan {scan.id}",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", fontName=_FONT_BOLD, fontSize=13,
                         textColor=_HDR_DARK, spaceAfter=6, spaceBefore=10)
    title_style = ParagraphStyle("CT", fontName=_FONT_BOLD, fontSize=22,
                                  textColor=_HDR_DARK, spaceAfter=10)
    sub_style = ParagraphStyle("CS", fontName=_FONT_REG, fontSize=12,
                                textColor=colors.HexColor("#7f8c8d"), spaceAfter=6)
    body_sm = ParagraphStyle("bsm", fontName=_FONT_REG, fontSize=8, leading=10)

    elements = []

    # Page de couverture
    elements.append(Spacer(1, 3 * cm))
    elements.append(Paragraph("MiniOutscan — Rapport de sécurité", title_style))
    elements.append(Paragraph(
        f"Scan #{scan.id} | Type : {scan.scan_type.value.upper()}", sub_style))
    scan_date = scan.finished_at or scan.created_at
    elements.append(Paragraph(
        f"Date du scan : {scan_date.strftime('%d/%m/%Y %H:%M UTC') if scan_date else 'N/A'}",
        sub_style))
    elements.append(Paragraph(
        f"Généré le : {datetime.now(timezone.utc).strftime('%d/%m/%Y %H:%M UTC')}",
        sub_style))
    elements.append(PageBreak())

    # Section agent
    agent_payload = None
    if scan.scan_type.value.lower() == "agent" and scan.raw_result:
        try:
            p = json.loads(scan.raw_result) if isinstance(scan.raw_result, str) else scan.raw_result
            if isinstance(p, dict):
                agent_payload = p
        except Exception:
            pass

    if agent_payload:
        _build_agent_elements(elements, styles, h1, agent_payload)
        elements.append(PageBreak())

    # Résumé des vulnérabilités
    elements.append(Paragraph("Résumé des vulnérabilités", h1))
    elements.append(Spacer(1, 0.3 * cm))

    sev_counts = {s: 0 for s in VulnSeverity}
    for v in vulnerabilities:
        sev_counts[v.severity] = sev_counts.get(v.severity, 0) + 1

    summary_data = [["Sévérité", "Nombre"]]
    for sev in (VulnSeverity.CRITICAL, VulnSeverity.HIGH, VulnSeverity.MEDIUM,
                VulnSeverity.LOW, VulnSeverity.INFO):
        summary_data.append([sev.value, str(sev_counts.get(sev, 0))])
    summary_data.append(["TOTAL", str(len(vulnerabilities))])

    sum_tbl = Table(summary_data, colWidths=[8 * cm, 4 * cm])
    sum_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _HDR_DARK),
        ("TEXTCOLOR",  (0, 0), (-1, 0), _HDR_WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), _FONT_BOLD),
        ("FONTNAME",   (0, 1), (-1, -1), _FONT_REG),
        ("FONTSIZE",   (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, _HDR_LIGHT]),
        ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#bdc3c7")),
        ("FONTNAME",   (0, -1), (-1, -1), _FONT_BOLD),
        ("GRID",       (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN",      (1, 0), (1, -1), "CENTER"),
    ]))
    elements.append(sum_tbl)
    elements.append(Spacer(1, 0.5 * cm))

    # Tableau des vulnérabilités
    if vulnerabilities:
        elements.append(Paragraph("Vulnérabilités détectées", h1))
        elements.append(Spacer(1, 0.3 * cm))

        table_data = [["CVE ID", "Titre", "Sévérité", "Score", "Cible", "Statut"]]
        for v in vulnerabilities:
            table_data.append([
                v.cve_id or "N/A",
                str(v.title or "")[:60],
                v.severity.value,
                f"{v.final_score:.1f}" if v.final_score is not None else "N/A",
                f"{v.target_host or 'N/A'}" + (f":{v.target_port}" if v.target_port else ""),
                v.status.value,
            ])

        findings_tbl = Table(
            table_data,
            colWidths=[2.5 * cm, 6 * cm, 2 * cm, 1.5 * cm, 3.5 * cm, 2 * cm],
            repeatRows=1,
        )
        findings_tbl.setStyle(_std_table_style())
        for row_idx, v in enumerate(vulnerabilities, start=1):
            cell_color = SEVERITY_COLORS.get(v.severity, colors.grey)
            findings_tbl.setStyle(TableStyle([
                ("BACKGROUND", (2, row_idx), (2, row_idx), cell_color),
                ("TEXTCOLOR",  (2, row_idx), (2, row_idx), colors.white),
                ("FONTNAME",   (2, row_idx), (2, row_idx), _FONT_BOLD),
            ]))
        elements.append(findings_tbl)

    doc.build(elements)
    buffer.seek(0)
    return buffer.read()


def generate_pci_pdf_report(scan: Scan, findings: List[PCIFinding]) -> bytes:
    """Delegate to pci_report module for PCI-specific PDF."""
    from pci.pci_report import generate_pci_pdf_report as _gen
    return _gen(scan, findings)
