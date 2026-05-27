# minioutscan/scoring/nvd_client.py
"""NVD API v2 client for fetching CVE/CVSS data with rate limiting and retries."""

import asyncio
import logging
from dataclasses import dataclass
from typing import Optional

import httpx

from config import settings

logger = logging.getLogger(__name__)

NVD_RATE_LIMIT_DELAY = 6.0  # seconds between requests without API key
NVD_RATE_LIMIT_DELAY_KEYED = 0.6  # seconds with API key
MAX_RETRIES = 3
RETRY_BACKOFF = 2.0


@dataclass
class CVSSData:
    """CVSS scoring data from NVD."""
    cve_id: str
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cvss_version: Optional[str]
    description: Optional[str]
    published: Optional[str]
    modified: Optional[str]


class NVDClient:
    """Async client for the NVD CVE API v2."""

    def __init__(self) -> None:
        self._headers: dict[str, str] = {"Accept": "application/json"}
        if settings.NVD_API_KEY:
            self._headers["apiKey"] = settings.NVD_API_KEY
        self._delay = NVD_RATE_LIMIT_DELAY_KEYED if settings.NVD_API_KEY else NVD_RATE_LIMIT_DELAY

    async def get_cve(self, cve_id: str) -> Optional[CVSSData]:
        """
        Fetch CVE data from NVD API.

        Args:
            cve_id: CVE identifier, e.g. 'CVE-2021-44228'

        Returns:
            CVSSData or None if not found/error
        """
        url = settings.NVD_BASE_URL
        params = {"cveId": cve_id}

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(timeout=30) as client:
                    response = await client.get(url, params=params, headers=self._headers)

                if response.status_code == 429:
                    wait = self._delay * attempt * RETRY_BACKOFF
                    logger.warning("NVD rate limit hit for %s, waiting %.1fs", cve_id, wait)
                    await asyncio.sleep(wait)
                    continue

                if response.status_code == 404:
                    logger.info("CVE %s not found in NVD", cve_id)
                    return None

                response.raise_for_status()
                data = response.json()

                vulnerabilities = data.get("vulnerabilities", [])
                if not vulnerabilities:
                    return None

                cve_data = vulnerabilities[0].get("cve", {})
                return self._parse_cve(cve_id, cve_data)

            except httpx.HTTPStatusError as exc:
                logger.error("NVD HTTP error for %s (attempt %d): %s", cve_id, attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(self._delay * attempt)
            except httpx.RequestError as exc:
                logger.error("NVD request error for %s (attempt %d): %s", cve_id, attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(self._delay * attempt)
            except Exception as exc:
                logger.error("Unexpected error fetching NVD for %s: %s", cve_id, exc)
                return None

        logger.error("All %d attempts failed for CVE %s", MAX_RETRIES, cve_id)
        return None

    def _parse_cve(self, cve_id: str, cve_data: dict) -> CVSSData:
        """Parse NVD CVE JSON into CVSSData dataclass."""
        # Extract description (English preferred)
        description = None
        for desc in cve_data.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value")
                break

        # Extract CVSS — prefer v3.1, fall back to v3.0, then v2.0
        cvss_score = None
        cvss_vector = None
        cvss_version = None

        metrics = cve_data.get("metrics", {})
        for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(version_key, [])
            if metric_list:
                metric = metric_list[0]
                cvss_data = metric.get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString")
                cvss_version = cvss_data.get("version")
                break

        return CVSSData(
            cve_id=cve_id,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cvss_version=cvss_version,
            description=description,
            published=cve_data.get("published"),
            modified=cve_data.get("lastModified"),
        )

    async def get_recent_cves(self, pub_start_date: str, pub_end_date: str) -> list[CVSSData]:
        """
        Fetch CVEs published within a date range.

        Args:
            pub_start_date: ISO 8601 date-time string (e.g. 2024-01-01T00:00:00.000)
            pub_end_date:   ISO 8601 date-time string

        Returns:
            List of CVSSData
        """
        url = settings.NVD_BASE_URL
        params = {
            "pubStartDate": pub_start_date,
            "pubEndDate": pub_end_date,
            "resultsPerPage": 2000,
        }
        results: list[CVSSData] = []

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(timeout=60) as client:
                    response = await client.get(url, params=params, headers=self._headers)

                if response.status_code == 429:
                    wait = self._delay * attempt * RETRY_BACKOFF
                    logger.warning("NVD rate limit hit, waiting %.1fs", wait)
                    await asyncio.sleep(wait)
                    continue

                response.raise_for_status()
                data = response.json()

                for item in data.get("vulnerabilities", []):
                    cve_data = item.get("cve", {})
                    cve_id = cve_data.get("id", "UNKNOWN")
                    results.append(self._parse_cve(cve_id, cve_data))

                await asyncio.sleep(self._delay)
                return results

            except Exception as exc:
                logger.error("NVD recent CVEs fetch error (attempt %d): %s", attempt, exc)
                if attempt < MAX_RETRIES:
                    await asyncio.sleep(self._delay * attempt)

        return results


# Module-level singleton
nvd_client = NVDClient()
