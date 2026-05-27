# minioutscan/tasks/pci_tasks.py
"""Celery task for PCI DSS compliance scans."""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import List

from tasks.celery_app import celery_app
from models.scan import Scan, ScanStatus
from models.pci_finding import PCIFinding, PCIFindingStatus

logger = logging.getLogger(__name__)


async def _update_scan_status(
    scan_id: int,
    status: ScanStatus,
    progress: float = 0.0,
    error: str | None = None,
) -> None:
    from api.dependencies import AsyncSessionLocal
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan:
            scan.status = status
            scan.progress = progress
            if error:
                scan.error_message = error
            if status == ScanStatus.RUNNING and not scan.started_at:
                scan.started_at = datetime.now(timezone.utc)
            if status in (ScanStatus.COMPLETED, ScanStatus.FAILED):
                scan.finished_at = datetime.now(timezone.utc)
            await db.commit()


@celery_app.task(bind=True, name="tasks.pci_tasks.run_pci_scan", max_retries=1)
def run_pci_scan(self, scan_id: int, targets: List[str]) -> dict:
    """
    Celery task: run a full PCI DSS v4.0.1 compliance scan.

    Args:
        scan_id: Database scan ID
        targets: List of target IPs/hostnames

    Returns:
        Summary dict with overall compliance status
    """
    logger.info("PCI scan task started: scan_id=%d, targets=%s", scan_id, targets)

    async def _run() -> dict:
        await _update_scan_status(scan_id, ScanStatus.RUNNING, 0.0)

        from scanner.network_scanner import network_scanner
        from pci.pci_scanner import run_pci_scan_for_target
        from api.dependencies import AsyncSessionLocal
        from sqlalchemy import select

        try:
            # Step 1: Nmap scan ciblé sur les ports PCI (rapide)
            port_data: dict[str, List[int]] = {}
            unreachable: set[str] = set()
            for target in targets:
                try:
                    hosts = network_scanner.scan_hosts_pci(target)
                    if not hosts:
                        logger.warning("Nmap found 0 hosts for %s — target unreachable from container", target)
                        port_data[target] = []
                        unreachable.add(target)
                    else:
                        for host in hosts:
                            port_data[host.ip] = host.open_ports
                            port_data[target] = host.open_ports  # also index by original target string
                            if host.hostname:
                                port_data[host.hostname] = host.open_ports
                except Exception as exc:
                    logger.warning("Nmap scan failed for %s: %s — continuing", target, exc)
                    port_data[target] = []
                    unreachable.add(target)

            await _update_scan_status(scan_id, ScanStatus.RUNNING, 30.0)

            # Step 2: Run PCI checks per target
            all_findings: List[PCIFinding] = []

            async with AsyncSessionLocal() as db:
                for i, target in enumerate(targets):
                    open_ports = port_data.get(target, [])
                    logger.info("Running PCI checks for %s (ports=%s)", target, open_ports[:20])

                    if target in unreachable:
                        pf = PCIFinding(
                            scan_id=scan_id,
                            requirement_id="11.3.1",
                            requirement_title="Scans de vulnérabilité internes effectués régulièrement",
                            status=PCIFindingStatus.WARNING,
                            target_host=target,
                            target_port=None,
                            evidence=f"Cible {target} injoignable depuis le container scanner (Nmap : 0 hôte). Conseil : utilisez l'IP LAN ou host.docker.internal au lieu de 127.0.0.1.",
                            recommendation="Vérifier que l'IP cible est accessible depuis le réseau Docker. Sur Docker Desktop utiliser host.docker.internal ou l'IP LAN de l'hôte.",
                        )
                        db.add(pf)
                        all_findings.append(pf)
                    else:
                        try:
                            result = await asyncio.wait_for(
                                run_pci_scan_for_target(
                                    target=target,
                                    open_ports=open_ports,
                                ),
                                timeout=120,
                            )

                            for check in result.findings:
                                pci_status = PCIFindingStatus[check.status] if check.status in PCIFindingStatus.__members__ else PCIFindingStatus.WARNING
                                pf = PCIFinding(
                                    scan_id=scan_id,
                                    requirement_id=check.requirement_id,
                                    requirement_title=check.requirement_title,
                                    status=pci_status,
                                    target_host=check.target_host,
                                    target_port=check.target_port,
                                    evidence=check.evidence,
                                    recommendation=check.recommendation,
                                )
                                db.add(pf)
                                all_findings.append(pf)

                        except Exception as exc:
                            logger.error("PCI checks failed for %s: %s", target, exc)

                    progress = 30.0 + ((i + 1) / len(targets)) * 65.0
                    await _update_scan_status(scan_id, ScanStatus.RUNNING, progress)

                await db.commit()

            await _update_scan_status(scan_id, ScanStatus.COMPLETED, 100.0)

            fail_count = sum(1 for f in all_findings if f.status == PCIFindingStatus.FAIL)
            overall = "FAIL" if fail_count > 0 else "PASS"
            logger.info(
                "PCI scan %d completed: %d findings, %d FAILs, overall=%s",
                scan_id, len(all_findings), fail_count, overall,
            )
            return {
                "scan_id": scan_id,
                "total_findings": len(all_findings),
                "fail_count": fail_count,
                "overall_status": overall,
            }

        except Exception as exc:
            logger.error("PCI scan %d failed: %s", scan_id, exc)
            await _update_scan_status(scan_id, ScanStatus.FAILED, error=str(exc))
            raise

    return asyncio.run(_run())
