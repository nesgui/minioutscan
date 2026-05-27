# minioutscan/api/routes/reports.py
"""Export routes for PDF, Excel and XML reports."""

import logging
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, get_current_user
from models.scan import Scan
from models.vulnerability import Vulnerability
from models.pci_finding import PCIFinding
from models.user import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/{scan_id}/pdf")
async def export_pdf(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StreamingResponse:
    """Export full scan report as PDF."""
    from reporting.pdf_report import generate_scan_pdf_report

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.final_score.desc().nulls_last())
    )
    vulnerabilities = vulns_result.scalars().all()

    try:
        pdf_bytes = generate_scan_pdf_report(scan, vulnerabilities)
    except Exception as exc:
        logger.error("PDF generation failed for scan %d: %s", scan_id, exc)
        raise HTTPException(status_code=500, detail="Échec de la génération du rapport PDF.")
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.pdf"},
    )


@router.get("/{scan_id}/excel")
async def export_excel(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StreamingResponse:
    """Export scan report as Excel workbook."""
    from reporting.excel_report import generate_excel_report

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
        .order_by(Vulnerability.final_score.desc().nulls_last())
    )
    vulnerabilities = vulns_result.scalars().all()

    pci_result = await db.execute(select(PCIFinding).where(PCIFinding.scan_id == scan_id))
    pci_findings = pci_result.scalars().all()

    try:
        excel_bytes = generate_excel_report(scan, vulnerabilities, pci_findings)
    except Exception as exc:
        logger.error("Excel generation failed for scan %d: %s", scan_id, exc)
        raise HTTPException(status_code=500, detail="Échec de la génération du rapport Excel.")
    return StreamingResponse(
        iter([excel_bytes]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.xlsx"},
    )


@router.get("/{scan_id}/xml")
async def export_xml(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StreamingResponse:
    """Export scan report as structured XML."""
    from reporting.xml_report import generate_xml_report

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
    )
    vulnerabilities = vulns_result.scalars().all()

    try:
        xml_bytes = generate_xml_report(scan, vulnerabilities)
    except Exception as exc:
        logger.error("XML generation failed for scan %d: %s", scan_id, exc)
        raise HTTPException(status_code=500, detail="Échec de la génération du rapport XML.")
    return StreamingResponse(
        iter([xml_bytes]),
        media_type="application/xml",
        headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.xml"},
    )
