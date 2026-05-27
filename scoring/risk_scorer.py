# minioutscan/scoring/risk_scorer.py
"""Risk scoring: combines CVSS, EPSS and asset criticality into a final score."""

import asyncio
import logging
from dataclasses import dataclass
from typing import Optional

from models.asset import AssetCriticality
from models.vulnerability import VulnSeverity
from scoring.nvd_client import nvd_client, CVSSData
from scoring.epss_client import epss_client, EPSSData

logger = logging.getLogger(__name__)

# Asset criticality weights
ASSET_WEIGHTS: dict[AssetCriticality, float] = {
    AssetCriticality.CRITICAL: 1.5,
    AssetCriticality.HIGH: 1.2,
    AssetCriticality.MEDIUM: 1.0,
    AssetCriticality.LOW: 0.7,
}


@dataclass
class EnrichedCVE:
    """Combined CVE enrichment from NVD + EPSS."""
    cve_id: str
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    description: Optional[str]
    final_score: Optional[float]
    severity: VulnSeverity


def compute_final_score(
    cvss: Optional[float],
    epss: Optional[float],
    criticality: AssetCriticality = AssetCriticality.MEDIUM,
) -> Optional[float]:
    """
    Compute the final risk score.

    Formula: score = (CVSS * 0.5 + EPSS_normalised * 0.5) * asset_weight * 10

    Args:
        cvss: CVSS base score (0.0–10.0)
        epss: EPSS probability (0.0–1.0)
        criticality: Asset criticality level

    Returns:
        Final score (0.0–100.0+) or None if both inputs are missing
    """
    if cvss is None and epss is None:
        return None

    cvss_norm = (cvss / 10.0) if cvss is not None else 0.0
    epss_norm = epss if epss is not None else 0.0

    weight = ASSET_WEIGHTS.get(criticality, 1.0)
    score = (cvss_norm * 0.5 + epss_norm * 0.5) * weight * 10.0
    return round(min(score, 100.0), 2)


def score_to_severity(score: Optional[float]) -> VulnSeverity:
    """
    Map a final score to a severity level.

    Thresholds:
        CRITICAL: >= 80
        HIGH:     >= 60
        MEDIUM:   >= 40
        LOW:      >= 20
        INFO:     < 20
    """
    if score is None:
        return VulnSeverity.INFO
    if score >= 80:
        return VulnSeverity.CRITICAL
    if score >= 60:
        return VulnSeverity.HIGH
    if score >= 40:
        return VulnSeverity.MEDIUM
    if score >= 20:
        return VulnSeverity.LOW
    return VulnSeverity.INFO


async def enrich_cve(
    cve_id: str,
    criticality: AssetCriticality = AssetCriticality.MEDIUM,
) -> EnrichedCVE:
    """
    Fetch NVD and EPSS data in parallel and compute final score.

    Args:
        cve_id: CVE identifier
        criticality: Target asset criticality

    Returns:
        EnrichedCVE with all scoring data populated
    """
    nvd_data: Optional[CVSSData]
    epss_data: Optional[EPSSData]

    try:
        nvd_data, epss_data = await asyncio.gather(
            nvd_client.get_cve(cve_id),
            epss_client.get_epss(cve_id),
            return_exceptions=False,
        )
    except Exception as exc:
        logger.error("Error enriching CVE %s: %s", cve_id, exc)
        nvd_data = None
        epss_data = None

    cvss = nvd_data.cvss_score if nvd_data else None
    cvss_vector = nvd_data.cvss_vector if nvd_data else None
    description = nvd_data.description if nvd_data else None
    epss = epss_data.epss_score if epss_data else None
    epss_pct = epss_data.percentile if epss_data else None

    final_score = compute_final_score(cvss, epss, criticality)
    severity = score_to_severity(final_score)

    return EnrichedCVE(
        cve_id=cve_id,
        cvss_score=cvss,
        cvss_vector=cvss_vector,
        epss_score=epss,
        epss_percentile=epss_pct,
        description=description,
        final_score=final_score,
        severity=severity,
    )
