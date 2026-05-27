# minioutscan/tasks/epss_backfill.py
"""
Celery task: backfill EPSS scores for vulnerabilities that have a CVE ID
but no epss_score yet (e.g. old SLS records or netsec records created before
EPSS enrichment was implemented).
"""

import asyncio
import logging

from sqlalchemy import select, update

from tasks.celery_app import celery_app
from models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)

BATCH_SIZE = 100  # How many CVEs to process per DB query round


@celery_app.task(name="tasks.epss_backfill.backfill_epss_scores")
def backfill_epss_scores() -> dict:
    """
    Find all Vulnerability rows that have a cve_id but null epss_score,
    fetch EPSS data in chunks, and update the rows.
    """
    logger.info("EPSS backfill: starting")

    async def _run() -> dict:
        from api.dependencies import AsyncSessionLocal
        from scoring.epss_client import epss_client

        updated = 0
        not_found = 0

        async with AsyncSessionLocal() as db:
            # Fetch all CVE IDs that need EPSS
            result = await db.execute(
                select(Vulnerability.id, Vulnerability.cve_id)
                .where(
                    Vulnerability.cve_id.isnot(None),
                    Vulnerability.epss_score.is_(None),
                )
            )
            rows = result.fetchall()

        if not rows:
            logger.info("EPSS backfill: nothing to update")
            return {"updated": 0, "not_found": 0}

        logger.info("EPSS backfill: %d vulnerabilities need EPSS enrichment", len(rows))

        # Deduplicate CVE IDs for the API call
        cve_id_to_vuln_ids: dict[str, list[int]] = {}
        for vuln_id, cve_id in rows:
            cve_id_to_vuln_ids.setdefault(cve_id, []).append(vuln_id)

        unique_cves = list(cve_id_to_vuln_ids.keys())
        logger.info("EPSS backfill: %d unique CVE IDs to query", len(unique_cves))

        # Fetch EPSS in chunks (chunking is now handled inside get_epss_batch)
        epss_map = await epss_client.get_epss_batch(unique_cves)
        logger.info("EPSS backfill: API returned data for %d CVEs", len(epss_map))

        # Persist updates in batches
        async with AsyncSessionLocal() as db:
            for cve_id, epss_data in epss_map.items():
                vuln_ids = cve_id_to_vuln_ids.get(cve_id, [])
                if not vuln_ids:
                    continue
                await db.execute(
                    update(Vulnerability)
                    .where(Vulnerability.id.in_(vuln_ids))
                    .values(
                        epss_score=epss_data.epss_score,
                        epss_percentile=epss_data.percentile,
                    )
                )
                updated += len(vuln_ids)

            # CVEs not returned by EPSS have no score yet (too new or not scored)
            missing_cves = set(unique_cves) - set(epss_map.keys())
            not_found = sum(len(cve_id_to_vuln_ids[c]) for c in missing_cves)
            if missing_cves:
                logger.info(
                    "EPSS backfill: %d CVEs have no EPSS score yet (too new or unscored): %s…",
                    len(missing_cves),
                    ", ".join(list(missing_cves)[:5]),
                )

            await db.commit()

        logger.info("EPSS backfill: updated %d rows, %d skipped (no EPSS)", updated, not_found)
        return {"updated": updated, "not_found": not_found}

    return asyncio.run(_run())
