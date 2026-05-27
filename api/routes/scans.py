# minioutscan/api/routes/scans.py
"""Scan launch, status polling, and management routes."""

import json
import logging
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from api.dependencies import get_db, get_current_user, require_analyst
from api.json_util import safe_target_strings
from models.scan import Scan, ScanType, ScanStatus
from models.user import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])


# ── Schemas ───────────────────────────────────────────────────────────────────
class ScanCreate(BaseModel):
    name: Optional[str] = None
    scan_type: ScanType
    targets: List[str]
    schedule_cron: Optional[str] = None


class ScanResponse(BaseModel):
    id: int
    name: Optional[str]
    scan_type: ScanType
    status: ScanStatus
    progress: float
    targets: Optional[List[str]]
    celery_task_id: Optional[str]
    error_message: Optional[str]
    created_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    raw_result: Optional[str] = None

    model_config = {"from_attributes": True}


def _normalize_targets(scan_type: ScanType, targets: List[str]) -> List[str]:
    """Normalise uniquement pour les anciens payloads ; plus de scan APPSEC."""
    _ = scan_type
    return targets


# ── Routes ────────────────────────────────────────────────────────────────────
@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def launch_scan(
    body: ScanCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> ScanResponse:
    """Crée un scan (audit réseau / PCI depuis cette route ou agent hors ligne)."""
    from tasks.scan_tasks import run_netsec_scan
    from tasks.pci_tasks import run_pci_scan

    if body.scan_type == ScanType.APPSEC:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=(
                "Le scan d’applications web (OWASP ZAP) est retiré. "
                "Utilisez l’audit des ports réseau (nettoyage des cibles réseau) "
                "et déployez l’agent MiniOutscan sur les postes pour la conformité "
                "(pare-feu, correctifs, chiffrement, politique des mots de passe)."
            ),
        )

    targets = _normalize_targets(body.scan_type, body.targets)

    scan = Scan(
        name=body.name,
        scan_type=body.scan_type,
        targets=json.dumps(targets),
        status=ScanStatus.PENDING,
        schedule_cron=body.schedule_cron,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    # Dispatch Celery task
    try:
        if body.scan_type == ScanType.NETSEC:
            task = run_netsec_scan.delay(scan.id, targets)
        elif body.scan_type == ScanType.PCI:
            task = run_pci_scan.delay(scan.id, targets)
        else:
            # AGENT scan is initiated from the agent side
            task = None

        if task:
            scan.celery_task_id = task.id
            await db.commit()
    except Exception as exc:
        logger.error("Failed to enqueue scan %d: %s", scan.id, exc)
        scan.status = ScanStatus.FAILED
        scan.error_message = str(exc)
        await db.commit()

    return ScanResponse(
        id=scan.id, name=scan.name, scan_type=scan.scan_type,
        status=scan.status, progress=scan.progress,
        targets=safe_target_strings(scan.targets, context=f"scan-{scan.id}-targets"),
        celery_task_id=scan.celery_task_id, error_message=scan.error_message,
        created_at=scan.created_at, started_at=scan.started_at, finished_at=scan.finished_at,
        raw_result=scan.raw_result,
    )


@router.get("", response_model=List[ScanResponse])
async def list_scans(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[ScanResponse]:
    """List all scans."""
    result = await db.execute(select(Scan).order_by(Scan.created_at.desc()))
    scans = result.scalars().all()
    return [
        ScanResponse(
            id=s.id, name=s.name, scan_type=s.scan_type, status=s.status,
            progress=s.progress,
            targets=safe_target_strings(s.targets, context=f"scan-{s.id}-targets"),
            celery_task_id=s.celery_task_id, error_message=s.error_message,
            created_at=s.created_at, started_at=s.started_at, finished_at=s.finished_at,
        )
        for s in scans
    ]


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> ScanResponse:
    """Get scan details."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanResponse(
        id=scan.id, name=scan.name, scan_type=scan.scan_type, status=scan.status,
        progress=scan.progress,
        targets=safe_target_strings(scan.targets, context=f"scan-{scan.id}-targets"),
        celery_task_id=scan.celery_task_id, error_message=scan.error_message,
        created_at=scan.created_at, started_at=scan.started_at,
        finished_at=scan.finished_at, raw_result=scan.raw_result,
    )


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_scan(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> None:
    """Cancel a running scan."""
    from tasks.celery_app import celery_app

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if scan.celery_task_id:
        try:
            celery_app.control.revoke(scan.celery_task_id, terminate=True)
        except Exception as exc:
            logger.warning("Failed to revoke Celery task %s: %s", scan.celery_task_id, exc)

    scan.status = ScanStatus.CANCELLED
    await db.commit()
    logger.info("Cancelled scan id=%d", scan_id)


@router.get("/{scan_id}/status")
async def scan_status_sse(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StreamingResponse:
    """
    Server-Sent Events endpoint for real-time scan status polling.
    Clients receive status/progress updates every 2 seconds until scan completes.
    """
    import asyncio

    async def event_generator():
        while True:
            async with db.begin():
                res = await db.execute(select(Scan).where(Scan.id == scan_id))
                scan = res.scalar_one_or_none()
            if not scan:
                yield f"data: {{\"error\": \"Scan not found\"}}\n\n"
                return
            payload = json.dumps({
                "id": scan.id,
                "status": scan.status.value,
                "progress": scan.progress,
            })
            yield f"data: {payload}\n\n"
            if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
                return
            await asyncio.sleep(2)

    return StreamingResponse(event_generator(), media_type="text/event-stream")
