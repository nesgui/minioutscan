# minioutscan/reporting/excel_report.py
"""Excel report generation using openpyxl."""

import io
import json
import logging
from datetime import datetime, timezone
from typing import List

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

from models.scan import Scan
from models.vulnerability import Vulnerability, VulnSeverity
from models.pci_finding import PCIFinding, PCIFindingStatus

logger = logging.getLogger(__name__)

SEV_FILLS = {
    "CRITICAL": PatternFill("solid", fgColor="C0392B"),
    "HIGH":     PatternFill("solid", fgColor="E67E22"),
    "MEDIUM":   PatternFill("solid", fgColor="F1C40F"),
    "LOW":      PatternFill("solid", fgColor="27AE60"),
    "INFO":     PatternFill("solid", fgColor="95A5A6"),
}

PCI_FILLS = {
    "PASS":     PatternFill("solid", fgColor="27AE60"),
    "FAIL":     PatternFill("solid", fgColor="E74C3C"),
    "WARNING":  PatternFill("solid", fgColor="F39C12"),
    "DISPUTED": PatternFill("solid", fgColor="95A5A6"),
}

COMPLIANCE_FILLS = {
    "CRITICAL": PatternFill("solid", fgColor="C0392B"),
    "HIGH":     PatternFill("solid", fgColor="E67E22"),
    "MEDIUM":   PatternFill("solid", fgColor="F1C40F"),
    "LOW":      PatternFill("solid", fgColor="27AE60"),
    "INFO":     PatternFill("solid", fgColor="95A5A6"),
}

HEADER_FONT = Font(bold=True, color="FFFFFF")
HEADER_FILL = PatternFill("solid", fgColor="2C3E50")


def _header_row(ws, headers: list[str]) -> None:
    ws.append(headers)
    for cell in ws[ws.max_row]:
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="center", wrap_text=True)


def _auto_width(ws) -> None:
    for col in ws.columns:
        max_len = max((len(str(cell.value or "")) for cell in col), default=0)
        ws.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 4, 60)


def _add_agent_sheets(wb, payload: dict) -> None:
    """Add agent-specific sheets to the workbook."""

    # ── Fiche poste ───────────────────────────────────────────────────────────
    ws_ep = wb.create_sheet("Poste (Agent)")
    _header_row(ws_ep, ["Champ", "Valeur"])
    ips = payload.get("ip_addresses") or []
    info_rows = [
        ("Poste (hostname)",           payload.get("hostname") or ""),
        ("Système d'exploitation",     payload.get("os") or ""),
        ("Version OS",                 payload.get("os_version") or ""),
        ("Architecture",               payload.get("machine") or ""),
        ("Processeur",                 payload.get("processor") or ""),
        ("Adresses IP",                ", ".join(str(i) for i in ips)),
        ("Date de collecte",           payload.get("collection_time") or ""),
        ("Ports TCP en écoute",        ", ".join(str(p) for p in (payload.get("tcp_listen_ports") or []))),
    ]
    for label, val in info_rows:
        ws_ep.append([label, val])
    _auto_width(ws_ep)

    # ── Mises à jour récentes ─────────────────────────────────────────────────
    recent = payload.get("recent_system_updates") or []
    if recent:
        ws_upd = wb.create_sheet("Mises à jour récentes")
        _header_row(ws_upd, ["Mise à jour"])
        for line in recent:
            ws_upd.append([str(line)])
        _auto_width(ws_upd)

    # ── Correctifs installés ──────────────────────────────────────────────────
    patches = payload.get("missing_patches") or []
    ws_kb = wb.create_sheet("Correctifs (KB)")
    _header_row(ws_kb, ["KB / Identifiant", "Description", "Date d'installation", "CVE", "Score CVSS"])
    for p in (patches if isinstance(patches, list) else []):
        ws_kb.append([
            str(p.get("kb_id") or ""),
            str(p.get("description") or ""),
            str(p.get("installed_on") or ""),
            str(p.get("cve_id") or ""),
            p.get("cvss_score") or "",
        ])
    _auto_width(ws_kb)

    # ── Logiciels installés ───────────────────────────────────────────────────
    software = payload.get("installed_software") or []
    ws_sw = wb.create_sheet("Logiciels installés")
    _header_row(ws_sw, ["Nom du logiciel", "Version", "CVE connu"])
    for s in (software if isinstance(software, list) else []):
        has_cve = "Oui" if s.get("has_known_cve") else "Non"
        ws_sw.append([
            str(s.get("name") or ""),
            str(s.get("version") or ""),
            has_cve,
        ])
    _auto_width(ws_sw)

    # ── Services actifs ───────────────────────────────────────────────────────
    services = payload.get("active_services") or []
    if services:
        ws_svc = wb.create_sheet("Services actifs")
        _header_row(ws_svc, ["Service"])
        for svc in services:
            ws_svc.append([str(svc)])
        _auto_width(ws_svc)

    # ── Comptes locaux ────────────────────────────────────────────────────────
    accounts = payload.get("local_accounts") or []
    if accounts:
        ws_acc = wb.create_sheet("Comptes locaux")
        _header_row(ws_acc, ["Compte"])
        for acc in accounts:
            ws_acc.append([str(acc)])
        _auto_width(ws_acc)

    # ── Contrôles de conformité ───────────────────────────────────────────────
    findings = payload.get("compliance_findings") or []
    ws_cf = wb.create_sheet("Conformité (Agent)")
    _header_row(ws_cf, ["Titre", "Catégorie", "Sévérité", "Description"])
    for f in (findings if isinstance(findings, list) else []):
        sev = str(f.get("severity") or "INFO").upper()
        ws_cf.append([
            str(f.get("title") or ""),
            str(f.get("category") or ""),
            sev,
            str(f.get("description") or ""),
        ])
        row_idx = ws_cf.max_row
        fill = COMPLIANCE_FILLS.get(sev)
        if fill:
            ws_cf.cell(row_idx, 3).fill = fill
            ws_cf.cell(row_idx, 3).font = Font(bold=True, color="FFFFFF")
    _auto_width(ws_cf)


def generate_excel_report(
    scan: Scan,
    vulnerabilities: List[Vulnerability],
    pci_findings: List[PCIFinding],
) -> bytes:
    wb = openpyxl.Workbook()

    # ── Résumé ────────────────────────────────────────────────────────────────
    ws_sum = wb.active
    ws_sum.title = "Résumé"
    ws_sum.append(["MiniOutscan — Rapport de sécurité"])
    ws_sum["A1"].font = Font(bold=True, size=16)
    ws_sum.append([])
    ws_sum.append(["Scan ID",   scan.id])
    ws_sum.append(["Type",      scan.scan_type.value.upper()])
    scan_date = scan.finished_at or scan.created_at
    ws_sum.append(["Date scan", scan_date.strftime("%Y-%m-%d %H:%M UTC") if scan_date else "N/A"])
    ws_sum.append(["Généré le", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")])
    ws_sum.append([])

    ws_sum.append(["Sévérité", "Nombre"])
    for cell in ws_sum[ws_sum.max_row]:
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL

    sev_counts = {s.value: 0 for s in VulnSeverity}
    for v in vulnerabilities:
        sev_counts[v.severity.value] += 1
    for sev, count in sev_counts.items():
        row = ws_sum.max_row + 1
        ws_sum.append([sev, count])
        fill = SEV_FILLS.get(sev)
        if fill:
            ws_sum.cell(row, 1).fill = fill
            ws_sum.cell(row, 1).font = Font(bold=True, color="FFFFFF")
    _auto_width(ws_sum)

    # ── Vulnérabilités ────────────────────────────────────────────────────────
    ws_vuln = wb.create_sheet("Vulnérabilités")
    _header_row(ws_vuln, ["ID", "CVE ID", "Titre", "Sévérité", "CVSS", "EPSS",
                           "Score final", "Cible", "Port", "Service", "Statut", "Source"])
    for v in vulnerabilities:
        ws_vuln.append([
            v.id, v.cve_id or "", (v.title or "")[:120],
            v.severity.value, v.cvss_score, v.epss_score, v.final_score,
            v.target_host or "", v.target_port, v.target_service or "",
            v.status.value, v.source or "",
        ])
        row_idx = ws_vuln.max_row
        fill = SEV_FILLS.get(v.severity.value)
        if fill:
            ws_vuln.cell(row_idx, 4).fill = fill
            ws_vuln.cell(row_idx, 4).font = Font(bold=True, color="FFFFFF")
    _auto_width(ws_vuln)

    # ── PCI DSS ───────────────────────────────────────────────────────────────
    ws_pci = wb.create_sheet("PCI DSS")
    _header_row(ws_pci, ["ID", "Exigence", "Titre", "Statut", "Cible", "Port",
                          "Preuve", "Recommandation", "Contesté", "Motif"])
    for f in pci_findings:
        status_str = f.status.value if not f.disputed else "DISPUTED"
        ws_pci.append([
            f.id, f.requirement_id, f.requirement_title[:80],
            status_str, f.target_host or "", f.target_port or "",
            (f.evidence or "")[:200], (f.recommendation or "")[:200],
            "Oui" if f.disputed else "Non", f.dispute_reason or "",
        ])
        row_idx = ws_pci.max_row
        fill = PCI_FILLS.get(status_str)
        if fill:
            ws_pci.cell(row_idx, 4).fill = fill
            ws_pci.cell(row_idx, 4).font = Font(bold=True, color="FFFFFF")
    _auto_width(ws_pci)

    # ── Données agent ─────────────────────────────────────────────────────────
    if scan.scan_type.value.lower() == "agent" and scan.raw_result:
        try:
            payload = json.loads(scan.raw_result) if isinstance(scan.raw_result, str) else scan.raw_result
            if isinstance(payload, dict):
                _add_agent_sheets(wb, payload)
        except Exception as exc:
            logger.warning("Excel: impossible de lire raw_result agent: %s", exc)

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    return buffer.read()
