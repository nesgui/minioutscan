# minioutscan/tasks/scan_tasks.py
"""Celery tasks for network and web application scans."""

import asyncio
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import List

from celery import shared_task
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tasks.celery_app import celery_app
from models.scan import Scan, ScanStatus
from models.vulnerability import Vulnerability, VulnSeverity, VulnStatus
from models.asset import AssetCriticality

logger = logging.getLogger(__name__)


def _get_db_session() -> AsyncSession:
    """Create a new async DB session for Celery tasks."""
    from api.dependencies import AsyncSessionLocal
    return AsyncSessionLocal()


async def _update_scan_status(
    scan_id: int,
    status: ScanStatus,
    progress: float = 0.0,
    error: str | None = None,
) -> None:
    async with _get_db_session() as db:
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


# ── Severity helpers ──────────────────────────────────────────────────────────

_GRYPE_SEV_MAP = {
    "CRITICAL": VulnSeverity.CRITICAL,
    "HIGH":     VulnSeverity.HIGH,
    "MEDIUM":   VulnSeverity.MEDIUM,
    "LOW":      VulnSeverity.LOW,
    "INFO":     VulnSeverity.INFO,
    "UNKNOWN":  VulnSeverity.INFO,
    "NEGLIGIBLE": VulnSeverity.INFO,
}


def _grype_sev_to_model(grype_sev: str) -> VulnSeverity:
    return _GRYPE_SEV_MAP.get(grype_sev.upper(), VulnSeverity.INFO)


# ── NetSec scan ───────────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.scan_tasks.run_netsec_scan", max_retries=1)
def run_netsec_scan(self, scan_id: int, targets: List[str]) -> dict:
    """
    Celery task: run a network security scan using Nmap, then match
    detected CPEs against the NVD vulnerability database via grype.
    """
    logger.info("NetSec scan task started: scan_id=%d, targets=%s", scan_id, targets)

    async def _run():
        await _update_scan_status(scan_id, ScanStatus.RUNNING, 0.0)

        from scanner.network_scanner import network_scanner
        from scanner.cpe_matcher import match_cpes_to_cves, build_cpe_host_index
        from scoring.epss_client import epss_client
        from scoring.risk_scorer import compute_final_score, score_to_severity

        all_hosts = []

        # ── Phase 1 : Nmap scan (0 → 50 %) ───────────────────────────────
        try:
            for i, target in enumerate(targets):
                logger.info("Scanning target %s (%d/%d)", target, i + 1, len(targets))
                hosts = network_scanner.scan_hosts(target)
                all_hosts.extend(hosts)
                progress = ((i + 1) / len(targets)) * 50.0
                await _update_scan_status(scan_id, ScanStatus.RUNNING, progress)
        except Exception as exc:
            logger.error("NetSec scan %d Nmap phase failed: %s", scan_id, exc)
            await _update_scan_status(scan_id, ScanStatus.FAILED, error=str(exc))
            raise

        # Save raw Nmap results to DB immediately
        async with _get_db_session() as db:
            result_obj = await db.execute(select(Scan).where(Scan.id == scan_id))
            scan = result_obj.scalar_one()
            scan.raw_result = json.dumps([{
                "ip": h.ip,
                "hostname": h.hostname,
                "state": h.state,
                "os": h.os_guess,
                "ports": sorted({*(h.open_ports or []), *[s.port for s in h.services]}),
            } for h in all_hosts])
            await db.commit()

        await _update_scan_status(scan_id, ScanStatus.RUNNING, 50.0)

        # ── Phase 2 : CPE → CVE matching with grype (50 → 80 %) ──────────
        logger.info("NetSec scan %d: starting CPE→CVE matching via grype", scan_id)
        grype_findings = match_cpes_to_cves(all_hosts)
        await _update_scan_status(scan_id, ScanStatus.RUNNING, 80.0)

        # ── Phase 3 : EPSS enrichment (80 → 90 %) ────────────────────────
        cve_ids = list({f.cve_id for f in grype_findings})
        epss_map = {}
        if cve_ids:
            try:
                epss_map = await epss_client.get_epss_batch(cve_ids)
                logger.info("NetSec scan %d: EPSS fetched for %d CVEs", scan_id, len(epss_map))
            except Exception as exc:
                logger.warning("NetSec scan %d: EPSS fetch failed: %s", scan_id, exc)

        await _update_scan_status(scan_id, ScanStatus.RUNNING, 90.0)

        # ── Phase 4 : Persist vulnerabilities (90 → 100 %) ───────────────
        # Build index: (artifact_name, artifact_version) → [(host_ip, service), ...]
        cpe_host_index = build_cpe_host_index(all_hosts)

        # Track which (host_ip, cpe_name, cpe_version) tuples have real CVE findings
        # so we can still emit an INFO fingerprint for services with NO CVEs.
        matched_host_cpe_keys: set = set()

        async with _get_db_session() as db:
            total_cve_vulns = 0

            for finding in grype_findings:
                key = (finding.artifact_name, finding.artifact_version)
                host_services = cpe_host_index.get(key, [])

                # Guard: if grype returns a finding with no matching host (shouldn't
                # happen, but handle gracefully), create a single host-less entry.
                if not host_services:
                    host_services = [(None, None)]

                epss_data = epss_map.get(finding.cve_id)
                epss_score = epss_data.epss_score if epss_data else None
                epss_pct = epss_data.percentile if epss_data else None

                # Use grype CVSS if available, otherwise fall back to severity map
                cvss = finding.cvss_score
                final_score = compute_final_score(cvss, epss_score, AssetCriticality.MEDIUM)
                severity = score_to_severity(final_score) if cvss is not None else _grype_sev_to_model(finding.severity)

                for host_ip, service in host_services:
                    port = service.port if service else None
                    svc_name = service.name if service else None

                    fix_note = (
                        f"Fix disponible en version(s) : {', '.join(finding.fix_versions)}"
                        if finding.fix_versions else None
                    )

                    vuln = Vulnerability(
                        scan_id=scan_id,
                        cve_id=finding.cve_id,
                        title=f"{finding.cve_id} — {finding.artifact_name} {finding.artifact_version}",
                        description=finding.description,
                        solution=fix_note,
                        cvss_score=cvss,
                        cvss_vector=finding.cvss_vector,
                        epss_score=epss_score,
                        epss_percentile=epss_pct,
                        final_score=final_score,
                        severity=severity,
                        status=VulnStatus.OPEN,
                        target_host=host_ip,
                        target_port=port,
                        target_service=svc_name,
                        source="netsec",
                    )
                    db.add(vuln)
                    total_cve_vulns += 1
                    if host_ip:
                        matched_host_cpe_keys.add((host_ip, finding.artifact_name, finding.artifact_version))

            # INFO fingerprints for services with CPE but NO CVE found by grype
            for host in all_hosts:
                for service in host.services:
                    if not service.cpe:
                        continue
                    from scanner.cpe_matcher import _normalize_cpe, _cpe_to_name_version
                    cpe23 = _normalize_cpe(service.cpe)
                    name, version = _cpe_to_name_version(cpe23)
                    if (host.ip, name, version) in matched_host_cpe_keys:
                        continue  # Already covered by real CVE findings
                    # Emit an INFO service fingerprint
                    db.add(Vulnerability(
                        scan_id=scan_id,
                        title=f"{service.name} {service.version or ''} sur {host.ip}:{service.port}",
                        description=(
                            f"Service détecté : {service.product} {service.version} "
                            f"({service.cpe}) — aucun CVE connu trouvé par grype."
                        ),
                        cvss_score=None,
                        final_score=0.0,
                        severity=VulnSeverity.INFO,
                        status=VulnStatus.OPEN,
                        target_host=host.ip,
                        target_port=service.port,
                        target_service=service.name,
                        source="netsec",
                    ))

            await db.commit()
            logger.info(
                "NetSec scan %d completed: %d hosts, %d CVE vulns from grype",
                scan_id, len(all_hosts), total_cve_vulns,
            )

        await _update_scan_status(scan_id, ScanStatus.COMPLETED, 100.0)
        return {"scan_id": scan_id, "hosts_scanned": len(all_hosts), "cve_vulns": total_cve_vulns}

    return asyncio.run(_run())


# ── Web scan ──────────────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.scan_tasks.run_web_scan", max_retries=1)
def run_web_scan(self, scan_id: int, targets: List[str]) -> dict:
    """
    Celery task: run a web application scan using OWASP ZAP.
    """
    logger.info("Web scan task started: scan_id=%d, targets=%s", scan_id, targets)

    async def _run():
        await _update_scan_status(scan_id, ScanStatus.RUNNING, 0.0)

        from scanner.web_scanner import web_scanner
        from scoring.risk_scorer import compute_final_score, score_to_severity

        total_alerts = 0

        try:
            async with _get_db_session() as db:
                for i, url in enumerate(targets):
                    if not url.startswith(("http://", "https://")):
                        url = f"http://{url}"
                    logger.info("Web scanning URL: %s", url)
                    result = web_scanner.scan_url(url)
                    total_alerts += len(result.alerts)

                    risk_to_cvss = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.5, "LOW": 2.0, "INFO": 0.0}

                    for alert in result.alerts:
                        cvss = risk_to_cvss.get(alert.risk, 0.0)
                        score = compute_final_score(cvss, None)
                        sev = score_to_severity(score)

                        vuln = Vulnerability(
                            scan_id=scan_id,
                            title=alert.alert,
                            description=alert.description[:1000] if alert.description else None,
                            solution=alert.solution[:500] if alert.solution else None,
                            cvss_score=cvss,
                            final_score=score,
                            severity=sev,
                            status=VulnStatus.OPEN,
                            target_host=url,
                            source="appsec",
                            details=json.dumps({
                                "url": alert.url,
                                "param": alert.param,
                                "evidence": alert.evidence,
                                "cwe": alert.cwe_id,
                                "owasp": alert.owasp_category,
                            }),
                        )
                        db.add(vuln)

                    progress = ((i + 1) / len(targets)) * 100.0
                    await _update_scan_status(scan_id, ScanStatus.RUNNING, progress)

                await db.commit()

            await _update_scan_status(scan_id, ScanStatus.COMPLETED, 100.0)
            logger.info("Web scan %d completed: %d alerts found", scan_id, total_alerts)
            return {"scan_id": scan_id, "alerts": total_alerts}

        except Exception as exc:
            logger.error("Web scan %d failed: %s", scan_id, exc)
            err_str = str(exc)
            if "Connection refused" in err_str or "Failed to establish" in err_str or "NewConnectionError" in err_str:
                friendly = "Le module de scan web (ZAP) est indisponible. Vérifiez qu'il est bien démarré."
            elif "MissingSchema" in err_str or "No scheme supplied" in err_str:
                friendly = "L'adresse cible n'est pas une URL valide. Utilisez http:// ou https:// devant l'adresse."
            elif "timeout" in err_str.lower():
                friendly = "La cible n'a pas répondu dans le délai imparti. Vérifiez que l'adresse est accessible."
            else:
                friendly = f"Erreur lors du scan : {err_str}"
            await _update_scan_status(scan_id, ScanStatus.FAILED, error=friendly)
            raise

    return asyncio.run(_run())
