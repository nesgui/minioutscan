# minioutscan/api/routes/vulnerabilities.py
"""Vulnerability list, detail and status update routes."""

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.dependencies import get_db, get_current_user, require_analyst
from models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from models.user import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


class VulnResponse(BaseModel):
    id: int
    scan_id: int
    asset_id: Optional[int]
    cve_id: Optional[str]
    title: str
    description: Optional[str]
    solution: Optional[str]
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    final_score: Optional[float]
    severity: VulnSeverity
    status: VulnStatus
    target_host: Optional[str]
    target_port: Optional[int]
    target_service: Optional[str]
    source: Optional[str]

    model_config = {"from_attributes": True}


class VulnStatusUpdate(BaseModel):
    status: VulnStatus
    note: Optional[str] = None


@router.get("", response_model=List[VulnResponse])
async def list_vulnerabilities(
    scan_id: Optional[int] = Query(None),
    severity: Optional[VulnSeverity] = Query(None),
    status: Optional[VulnStatus] = Query(None),
    cve_id: Optional[str] = Query(None),
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[VulnResponse]:
    """List vulnerabilities with optional filters, sorted by final_score descending."""
    q = select(Vulnerability).order_by(Vulnerability.final_score.desc().nulls_last())
    if scan_id:
        q = q.where(Vulnerability.scan_id == scan_id)
    if severity:
        q = q.where(Vulnerability.severity == severity)
    if status:
        q = q.where(Vulnerability.status == status)
    if cve_id:
        q = q.where(Vulnerability.cve_id == cve_id)
    if min_cvss is not None:
        q = q.where(Vulnerability.cvss_score >= min_cvss)

    result = await db.execute(q)
    return [VulnResponse.model_validate(v) for v in result.scalars().all()]


@router.get("/{vuln_id}", response_model=VulnResponse)
async def get_vulnerability(
    vuln_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> VulnResponse:
    """Get a single vulnerability by ID."""
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return VulnResponse.model_validate(vuln)


@router.patch("/{vuln_id}/status", response_model=VulnResponse)
async def update_vuln_status(
    vuln_id: int,
    body: VulnStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> VulnResponse:
    """Update vulnerability status (fixed, accepted, false_positive)."""
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.status = body.status
    if body.note:
        vuln.status_note = body.note
    await db.commit()
    await db.refresh(vuln)
    logger.info("Vulnerability %d status updated to %s", vuln_id, body.status)
    return VulnResponse.model_validate(vuln)
