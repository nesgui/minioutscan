# minioutscan/tasks/sls_tasks.py
"""Periodic Celery Beat task for Scanning-Less Scanning."""

import asyncio
import logging

from tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


@celery_app.task(name="tasks.sls_tasks.run_sls_task")
def run_sls_task() -> dict:
    """
    Periodic Celery task: run Scanning-Less Scanning to detect new CVEs
    matching known assets without relaunching a full scan.
    Scheduled by Celery Beat daily at 03:00 UTC.

    Returns:
        Summary dict with new vulnerability count
    """
    logger.info("SLS periodic task started")

    async def _run() -> dict:
        from api.dependencies import AsyncSessionLocal
        from scanner.sls import run_sls_check

        async with AsyncSessionLocal() as db:
            new_vulns = await run_sls_check(db)

        logger.info("SLS periodic task completed: %d new vulns", len(new_vulns))
        return {"new_vulnerabilities": len(new_vulns)}

    return asyncio.run(_run())
