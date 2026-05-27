# minioutscan/scoring/epss_client.py
"""FIRST.org EPSS API client for fetching exploitation probability scores."""

import asyncio
import logging
from dataclasses import dataclass
from typing import Optional

import httpx

from config import settings

logger = logging.getLogger(__name__)

MAX_RETRIES = 3
RETRY_BACKOFF = 2.0
RATE_LIMIT_DELAY = 1.0  # EPSS is generous but let's be respectful


@dataclass
class EPSSData:
    """EPSS scoring data from FIRST.org."""
    cve_id: str
    epss_score: Optional[float]
    percentile: Optional[float]
    date: Optional[str]


class EPSSClient:
    """Async client for the FIRST.org EPSS API."""

    def __init__(self) -> None:
        self._base_url = settings.EPSS_BASE_URL

    async def get_epss(self, cve_id: str) -> Optional[EPSSData]:
        """
        Fetch EPSS score for a single CVE.

        Args:
            cve_id: CVE identifier, e.g. 'CVE-2021-44228'

        Returns:
            EPSSData or None
        """
        url = self._base_url
        params = {"cve": cve_id}

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(timeout=20) as client:
                    response = await client.get(url, params=params)

                if response.status_code == 429:
                    wait = RATE_LIMIT_DELAY * attempt * RETRY_BACKOFF
                    logger.warning("EPSS rate limit hit for %s, waiting %.1fs", cve_id, wait)
                    await asyncio.sleep(wait)
                    continue

                if response.status_code == 404:
                    return None

                response.raise_for_status()
                data = response.json()

                epss_list = data.get("data", [])
                if not epss_list:
                    return EPSSData(cve_id=cve_id, epss_score=None, percentile=None, date=None)

                entry = epss_list[0]
                return EPSSData(
                    cve_id=entry.get("cve", cve_id),
                    epss_score=float(entry.get("epss", 0.0)),
                    percentile=float(entry.get("percentile", 0.0)),
                    date=entry.get("date"),
                )

            except httpx.HTTPStatusError as exc:
                logger.error("EPSS HTTP error for %s (attempt %d): %s", cve_id, attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(RATE_LIMIT_DELAY * attempt)
            except httpx.RequestError as exc:
                logger.error("EPSS request error for %s (attempt %d): %s", cve_id, attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(RATE_LIMIT_DELAY * attempt)
            except Exception as exc:
                logger.error("Unexpected EPSS error for %s: %s", cve_id, exc)
                return None

        return None

    async def get_epss_batch(self, cve_ids: list[str]) -> dict[str, EPSSData]:
        """
        Fetch EPSS scores for multiple CVEs.

        The EPSS API caps results at 100 per request and may reject very long URLs,
        so CVE IDs are chunked into groups of 100 with individual requests.

        Args:
            cve_ids: List of CVE identifiers

        Returns:
            Dict mapping CVE ID to EPSSData
        """
        if not cve_ids:
            return {}

        results: dict[str, EPSSData] = {}
        chunk_size = 100

        for start in range(0, len(cve_ids), chunk_size):
            chunk = cve_ids[start : start + chunk_size]
            chunk_results = await self._fetch_chunk(chunk)
            results.update(chunk_results)
            if start + chunk_size < len(cve_ids):
                await asyncio.sleep(RATE_LIMIT_DELAY)

        return results

    async def _fetch_chunk(self, cve_ids: list[str]) -> dict[str, EPSSData]:
        """Fetch EPSS for a single chunk of ≤100 CVE IDs."""
        # Build URL with literal commas to avoid %2C encoding issues on some proxies
        url = f"{self._base_url}?cve={','.join(cve_ids)}&limit={len(cve_ids)}"
        results: dict[str, EPSSData] = {}

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(timeout=30) as client:
                    response = await client.get(url)

                if response.status_code == 429:
                    wait = RATE_LIMIT_DELAY * attempt * RETRY_BACKOFF
                    await asyncio.sleep(wait)
                    continue

                response.raise_for_status()
                data = response.json()

                for entry in data.get("data", []):
                    cve = entry.get("cve")
                    if cve:
                        results[cve] = EPSSData(
                            cve_id=cve,
                            epss_score=float(entry.get("epss", 0.0)),
                            percentile=float(entry.get("percentile", 0.0)),
                            date=entry.get("date"),
                        )
                return results

            except Exception as exc:
                logger.error("EPSS chunk fetch error (attempt %d): %s", attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(RATE_LIMIT_DELAY * attempt)

        return results


# Module-level singleton
epss_client = EPSSClient()
