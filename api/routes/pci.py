# minioutscan/api/routes/pci.py
"""PCI DSS scan routes with finding dispute and PDF export."""

import json
import logging
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, get_current_user, require_analyst
from models.pci_finding import PCIFinding, PCIFindingStatus
from models.scan import Scan, ScanType, ScanStatus
from models.user import User
from pci.pci_requirements import PCI_REQUIREMENTS

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/pci", tags=["pci"])


# ── Schemas ───────────────────────────────────────────────────────────────────
class PCIScanCreate(BaseModel):
    targets: List[str]
    name: Optional[str] = "PCI DSS Scan"


class PCIFindingResponse(BaseModel):
    id: int
    requirement_id: str
    requirement_title: str
    status: PCIFindingStatus
    target_host: Optional[str]
    target_port: Optional[int]
    evidence: Optional[str]
    recommendation: Optional[str]
    disputed: bool
    dispute_reason: Optional[str]

    model_config = {"from_attributes": True}


class PCIRequirementSummary(BaseModel):
    requirement_id: str
    title: str
    status: str  # PASS / FAIL / WARNING / NOT_TESTED
    finding_count: int


class PCIScanResponse(BaseModel):
    scan_id: int
    status: ScanStatus
    overall_status: str  # PASS / FAIL / WARNING
    requirement_summaries: List[PCIRequirementSummary]
    findings: List[PCIFindingResponse]


class PCIScanListItem(BaseModel):
    scan_id: int
    name: Optional[str]
    status: ScanStatus
    overall_status: str
    fail_count: int
    targets: Optional[str]
    created_at: Optional[datetime]

    model_config = {"from_attributes": True}


class DisputeRequest(BaseModel):
    reason: str


class RequirementResponse(BaseModel):
    id: str
    title: str
    description: str
    version: str


# ── Routes ────────────────────────────────────────────────────────────────────
@router.get("/scans", response_model=List[PCIScanListItem])
async def list_pci_scans(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[PCIScanListItem]:
    """List all PCI scans with summary (fail_count, overall_status)."""
    scans_result = await db.execute(
        select(Scan).where(Scan.scan_type == ScanType.PCI).order_by(Scan.id.desc())
    )
    scans = scans_result.scalars().all()

    items: List[PCIScanListItem] = []
    for scan in scans:
        findings_result = await db.execute(
            select(PCIFinding).where(PCIFinding.scan_id == scan.id)
        )
        findings = findings_result.scalars().all()

        fail_count = sum(1 for f in findings if f.status == PCIFindingStatus.FAIL and not f.disputed)
        overall_fail = fail_count > 0
        overall_warn = any(f.status == PCIFindingStatus.WARNING for f in findings)

        if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
            overall_status = "PENDING"
        elif not findings:
            overall_status = "NO_DATA"
        else:
            overall_status = "FAIL" if overall_fail else ("WARNING" if overall_warn else "PASS")

        items.append(PCIScanListItem(
            scan_id=scan.id,
            name=scan.name,
            status=scan.status,
            overall_status=overall_status,
            fail_count=fail_count,
            targets=scan.targets,
            created_at=scan.created_at,
        ))

    return items


@router.post("/scans", status_code=201)
async def launch_pci_scan(
    body: PCIScanCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict:
    """Launch a PCI DSS compliance scan."""
    from tasks.pci_tasks import run_pci_scan

    scan = Scan(
        name=body.name,
        scan_type=ScanType.PCI,
        targets=json.dumps(body.targets),
        status=ScanStatus.PENDING,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    try:
        task = run_pci_scan.delay(scan.id, body.targets)
        scan.celery_task_id = task.id
        await db.commit()
    except Exception as exc:
        logger.error("Failed to enqueue PCI scan %d: %s", scan.id, exc)
        scan.status = ScanStatus.FAILED
        scan.error_message = str(exc)
        await db.commit()

    return {"scan_id": scan.id, "status": scan.status.value}


@router.get("/scans/{scan_id}", response_model=PCIScanResponse)
async def get_pci_scan_results(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PCIScanResponse:
    """Retrieve PCI scan results with requirement summaries."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id, Scan.scan_type == ScanType.PCI))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="PCI scan not found")

    findings_result = await db.execute(
        select(PCIFinding).where(PCIFinding.scan_id == scan_id)
    )
    findings = findings_result.scalars().all()

    # Build per-requirement summary
    req_map: dict[str, list[PCIFinding]] = {}
    for f in findings:
        req_map.setdefault(f.requirement_id, []).append(f)

    summaries: List[PCIRequirementSummary] = []
    overall_fail = False
    overall_warn = False

    for req_id, req_findings in req_map.items():
        if any(f.status == PCIFindingStatus.FAIL and not f.disputed for f in req_findings):
            req_status = "FAIL"
            overall_fail = True
        elif any(f.status == PCIFindingStatus.WARNING for f in req_findings):
            req_status = "WARNING"
            overall_warn = True
        else:
            req_status = "PASS"
        req_title = req_findings[0].requirement_title
        summaries.append(PCIRequirementSummary(
            requirement_id=req_id,
            title=req_title,
            status=req_status,
            finding_count=len(req_findings),
        ))

    if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        overall_status = "PENDING"
    elif not findings:
        overall_status = "NO_DATA"
    else:
        overall_status = "FAIL" if overall_fail else ("WARNING" if overall_warn else "PASS")

    return PCIScanResponse(
        scan_id=scan.id,
        status=scan.status,
        overall_status=overall_status,
        requirement_summaries=sorted(summaries, key=lambda x: x.requirement_id),
        findings=[PCIFindingResponse.model_validate(f) for f in findings],
    )


@router.post("/scans/{scan_id}/findings/{finding_id}/dispute")
async def dispute_finding(
    scan_id: int,
    finding_id: int,
    body: DisputeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> dict:
    """Contest a PCI finding as a false positive."""
    result = await db.execute(
        select(PCIFinding).where(PCIFinding.id == finding_id, PCIFinding.scan_id == scan_id)
    )
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    finding.disputed = True
    finding.dispute_reason = body.reason
    finding.dispute_by = current_user.email
    finding.status = PCIFindingStatus.DISPUTED
    await db.commit()
    logger.info("Finding %d disputed by %s", finding_id, current_user.email)
    return {"message": "Finding marked as disputed", "finding_id": finding_id}


@router.get("/requirements", response_model=List[RequirementResponse])
async def list_pci_requirements(
    _: User = Depends(get_current_user),
) -> List[RequirementResponse]:
    """Return all 12 PCI DSS v4.0.1 requirements."""
    return [
        RequirementResponse(
            id=r["id"], title=r["title"], description=r["description"], version=r["version"]
        )
        for r in PCI_REQUIREMENTS
    ]


@router.get("/scans/{scan_id}/report/pdf")
async def export_pci_pdf(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StreamingResponse:
    """Generate and stream PCI compliance PDF report."""
    from reporting.pdf_report import generate_pci_pdf_report

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings_result = await db.execute(select(PCIFinding).where(PCIFinding.scan_id == scan_id))
    findings = findings_result.scalars().all()

    try:
        pdf_bytes = generate_pci_pdf_report(scan, findings)
    except Exception as exc:
        logger.error("PCI PDF generation failed for scan %d: %s", scan_id, exc)
        raise HTTPException(status_code=500, detail="Échec de la génération du rapport PCI PDF.")
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=pci_report_{scan_id}.pdf"},
    )
