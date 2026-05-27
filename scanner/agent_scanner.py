# minioutscan/scanner/agent_scanner.py
"""Agent scanner: processes agent reports on the server side."""

import json
import logging
from dataclasses import dataclass, field
from typing import List, Optional

logger = logging.getLogger(__name__)


@dataclass
class AgentFinding:
    """A vulnerability or configuration issue found by an agent."""
    cve_id: Optional[str]
    title: str
    description: Optional[str]
    cvss_score: Optional[float]
    severity: str
    category: str  # missing_patch / outdated_software / config_issue / local_account
    affected_component: Optional[str] = None
    version: Optional[str] = None


@dataclass
class AgentReport:
    """Parsed agent endpoint report."""
    hostname: str
    os: Optional[str]
    os_version: Optional[str]
    ip_addresses: List[str] = field(default_factory=list)
    installed_software: List[dict] = field(default_factory=list)
    missing_patches: List[dict] = field(default_factory=list)
    local_accounts: List[str] = field(default_factory=list)
    active_services: List[str] = field(default_factory=list)
    vulnerabilities: List[AgentFinding] = field(default_factory=list)
    collection_time: Optional[str] = None


def parse_agent_report(payload: dict) -> AgentReport:
    """
    Parse raw agent report payload into structured AgentReport.

    Args:
        payload: JSON payload from POST /agent/report

    Returns:
        AgentReport with structured data
    """
    findings: List[AgentFinding] = []

    # Process missing patches
    for patch in payload.get("missing_patches", []):
        cve_id = patch.get("cve_id")
        cvss = patch.get("cvss_score")
        findings.append(AgentFinding(
            cve_id=cve_id,
            title=patch.get("title", f"Missing patch: {patch.get('kb_id', 'unknown')}"),
            description=patch.get("description"),
            cvss_score=cvss,
            severity=_cvss_to_severity(cvss),
            category="missing_patch",
            affected_component=patch.get("component"),
        ))

    # Process outdated software
    for sw in payload.get("installed_software", []):
        if sw.get("has_known_cve"):
            findings.append(AgentFinding(
                cve_id=sw.get("cve_id"),
                title=f"Outdated software: {sw.get('name')} {sw.get('version')}",
                description=sw.get("vulnerability_description"),
                cvss_score=sw.get("cvss_score"),
                severity=_cvss_to_severity(sw.get("cvss_score")),
                category="outdated_software",
                affected_component=sw.get("name"),
                version=sw.get("version"),
            ))

    return AgentReport(
        hostname=payload.get("hostname", "unknown"),
        os=payload.get("os"),
        os_version=payload.get("os_version"),
        ip_addresses=payload.get("ip_addresses", []),
        installed_software=payload.get("installed_software", []),
        missing_patches=payload.get("missing_patches", []),
        local_accounts=payload.get("local_accounts", []),
        active_services=payload.get("active_services", []),
        vulnerabilities=findings,
        collection_time=payload.get("collection_time"),
    )


def _cvss_to_severity(cvss: Optional[float]) -> str:
    """Map CVSS score to severity string."""
    if cvss is None:
        return "INFO"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss >= 0.1:
        return "LOW"
    return "INFO"
