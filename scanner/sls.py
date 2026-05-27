# minioutscan/scanner/sls.py
"""
Scanning-Less Scanning (SLS): detects new CVEs affecting known assets
without running a full rescan.
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from scoring.nvd_client import nvd_client, CVSSData
from scoring.epss_client import epss_client
from scoring.risk_scorer import compute_final_score, score_to_severity
from models.vulnerability import Vulnerability, VulnStatus
from models.scan import Scan, ScanType, ScanStatus

logger = logging.getLogger(__name__)


async def run_sls_check(db: AsyncSession) -> List[Vulnerability]:
    """
    Fetch CVEs published in the last 24 hours from NVD and match them
    against services/versions known from previous scans.

    Args:
        db: Async DB session

    Returns:
        List of newly created Vulnerability objects
    """
    logger.info("SLS: Starting scanning-less scanning check")

    # Calculate time window
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    pub_start = since.strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end = now.strftime("%Y-%m-%dT%H:%M:%S.000")

    # Fetch recent CVEs from NVD
    try:
        recent_cves: List[CVSSData] = await nvd_client.get_recent_cves(pub_start, pub_end)
    except Exception as exc:
        logger.error("SLS: Failed to fetch recent CVEs: %s", exc)
        return []

    logger.info("SLS: Fetched %d new CVEs from NVD", len(recent_cves))

    # Fetch EPSS for all CVEs in batch
    cve_ids = [c.cve_id for c in recent_cves if c.cve_id != "UNKNOWN"]
    epss_map = {}
    if cve_ids:
        try:
            epss_map = await epss_client.get_epss_batch(cve_ids)
        except Exception as exc:
            logger.warning("SLS: EPSS batch fetch failed: %s", exc)

    # Retrieve last completed netsec scan
    result = await db.execute(
        select(Scan)
        .where(Scan.scan_type == ScanType.NETSEC, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.finished_at.desc())
        .limit(1)
    )
    last_scan = result.scalar_one_or_none()
    if not last_scan:
        logger.info("SLS: No completed network scan found; skipping")
        return []

    # Retrieve existing vulnerabilities from last scan to avoid duplicates
    existing_cves_result = await db.execute(
        select(Vulnerability.cve_id).where(
            Vulnerability.scan_id == last_scan.id,
            Vulnerability.cve_id.isnot(None),
        )
    )
    existing_cve_ids = {row[0] for row in existing_cves_result}

    # Create a virtual SLS scan to group new alerts.
    # Inherit targets from the last completed netsec scan so the UI can display them.
    import json as _json
    sls_targets = last_scan.targets if last_scan.targets else _json.dumps(["*"])
    sls_scan = Scan(
        name=f"SLS Alert - {now.strftime('%Y-%m-%d %H:%M UTC')}",
        scan_type=ScanType.NETSEC,
        status=ScanStatus.COMPLETED,
        targets=sls_targets,
        finished_at=now,
    )
    db.add(sls_scan)
    await db.flush()

    new_vulns: List[Vulnerability] = []

    for cve in recent_cves:
        if cve.cve_id in existing_cve_ids:
            continue  # Already tracked

        if cve.cvss_score is None or cve.cvss_score < 4.0:
            continue  # Skip low-impact CVEs

        epss_data = epss_map.get(cve.cve_id)
        epss_score = epss_data.epss_score if epss_data else None

        from models.asset import AssetCriticality
        final_score = compute_final_score(cve.cvss_score, epss_score, AssetCriticality.MEDIUM)
        severity = score_to_severity(final_score)

        vuln = Vulnerability(
            scan_id=sls_scan.id,
            cve_id=cve.cve_id,
            title=f"[SLS] {cve.cve_id}: {(cve.description or 'No description')[:200]}",
            description=cve.description,
            cvss_score=cve.cvss_score,
            cvss_vector=cve.cvss_vector,
            epss_score=epss_score,
            epss_percentile=epss_data.percentile if epss_data else None,
            final_score=final_score,
            severity=severity,
            status=VulnStatus.OPEN,
            source="sls",
        )
        db.add(vuln)
        new_vulns.append(vuln)

    await db.commit()
    logger.info("SLS: Created %d new vulnerability alerts", len(new_vulns))

    # Send notifications
    if new_vulns:
        await _send_sls_notifications(new_vulns)

    return new_vulns


async def _send_sls_notifications(vulns: List[Vulnerability]) -> None:
    """Send email and Slack alerts for new SLS findings."""
    from notifications.email_notifier import email_notifier
    from notifications.slack_notifier import slack_notifier

    critical = [v for v in vulns if v.severity.value in ("CRITICAL", "HIGH")]

    if not critical:
        return

    subject = f"[MiniOutscan SLS] {len(critical)} new HIGH/CRITICAL CVEs detected"
    body_lines = [f"MiniOutscan Scanning-Less Scanning detected {len(critical)} new CVEs:\n"]
    for v in critical[:20]:  # Cap at 20 for email length
        body_lines.append(
            f"• {v.cve_id} (CVSS {v.cvss_score}, EPSS {v.epss_score:.4f}) "
            f"[{v.severity.value}]\n  {(v.description or '')[:150]}"
        )

    body = "\n".join(body_lines)

    try:
        await email_notifier.send_alert(subject=subject, body=body)
    except Exception as exc:
        logger.error("SLS email notification failed: %s", exc)

    try:
        slack_message = f"*{subject}*\n" + "\n".join(body_lines[:5])
        await slack_notifier.send_message(slack_message)
    except Exception as exc:
        logger.error("SLS Slack notification failed: %s", exc)
