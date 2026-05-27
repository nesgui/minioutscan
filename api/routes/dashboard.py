# minioutscan/api/routes/dashboard.py
"""Dashboard route: global stats and top vulnerabilities."""

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, get_current_user
from models.scan import Scan, ScanType, ScanStatus
from models.vulnerability import Vulnerability, VulnStatus
from models.pci_finding import PCIFinding, PCIFindingStatus
from models.asset import Asset
from models.user import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _severity_label(sev: object | None) -> str:
    """Libellé severity pour l’API (SQLAlchemy peut renvoyer enum ou chaîne suivant le dialecte)."""
    if sev is None:
        return "INFO"
    val = getattr(sev, "value", None)
    if isinstance(val, str):
        return val
    return str(sev)


class SeverityCount(BaseModel):
    severity: str
    count: int


class DashboardResponse(BaseModel):
    total_assets: int
    total_scans: int
    running_scans: int
    total_vulnerabilities: int
    open_vulnerabilities: int
    severity_breakdown: List[SeverityCount]
    pci_last_status: Optional[str]
    top_vulnerabilities: List[dict]


@router.get("", response_model=DashboardResponse)
async def get_dashboard(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DashboardResponse:
    """Return global statistics for the dashboard."""
    # Asset count
    asset_count = (await db.execute(select(func.count(Asset.id)))).scalar() or 0

    # Scan counts
    scan_count = (await db.execute(select(func.count(Scan.id)))).scalar() or 0
    running = (await db.execute(
        select(func.count(Scan.id)).where(Scan.status == ScanStatus.RUNNING)
    )).scalar() or 0

    # Vulnerability counts
    total_vulns = (await db.execute(select(func.count(Vulnerability.id)))).scalar() or 0
    open_vulns = (await db.execute(
        select(func.count(Vulnerability.id)).where(Vulnerability.status == VulnStatus.OPEN)
    )).scalar() or 0

    # Severity breakdown
    sev_result = await db.execute(
        select(Vulnerability.severity, func.count(Vulnerability.id))
        .where(Vulnerability.status == VulnStatus.OPEN)
        .group_by(Vulnerability.severity)
    )
    severity_breakdown = [
        SeverityCount(severity=_severity_label(row[0]), count=int(row[1]))
        for row in sev_result.all()
    ]

    # Last PCI scan status
    pci_scan_result = await db.execute(
        select(Scan).where(Scan.scan_type == ScanType.PCI, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at.desc()).limit(1)
    )
    pci_scan = pci_scan_result.scalar_one_or_none()
    pci_last_status = None
    if pci_scan:
        findings_result = await db.execute(
            select(PCIFinding).where(PCIFinding.scan_id == pci_scan.id)
        )
        findings = findings_result.scalars().all()
        if any(f.status == PCIFindingStatus.FAIL and not f.disputed for f in findings):
            pci_last_status = "FAIL"
        elif any(f.status == PCIFindingStatus.WARNING for f in findings):
            pci_last_status = "WARNING"
        else:
            pci_last_status = "PASS"

    # Top 10 open vulnerabilities by score
    top_result = await db.execute(
        select(Vulnerability)
        .where(Vulnerability.status == VulnStatus.OPEN)
        .order_by(Vulnerability.final_score.desc().nulls_last())
        .limit(10)
    )
    top_vulns = [
        {
            "id": v.id,
            "cve_id": v.cve_id,
            "title": v.title,
            "severity": _severity_label(v.severity),
            "final_score": v.final_score,
            "target_host": v.target_host,
        }
        for v in top_result.scalars().all()
    ]

    return DashboardResponse(
        total_assets=asset_count,
        total_scans=scan_count,
        running_scans=running,
        total_vulnerabilities=total_vulns,
        open_vulnerabilities=open_vulns,
        severity_breakdown=severity_breakdown,
        pci_last_status=pci_last_status,
        top_vulnerabilities=top_vulns,
    )
