# minioutscan/pci/pci_scanner.py
"""PCI DSS v4.0.1 scan orchestration: coordinates all requirement checks."""

import asyncio
import logging
from dataclasses import dataclass
from typing import List, Optional, Union

from config import settings
from pci.pci_checks import (
    PCICheck,
    check_req1_open_ports,
    check_req2_insecure_protocols,
    check_req2_default_credentials,
    check_req3_exposed_databases,
    check_req4_tls,
    check_req4_cipher_suites,
    check_req5_antimalware,
    check_req6_security_headers,
    check_req6_zap_findings,
    check_req7_admin_exposure,
    check_req8_auth,
    check_req8_account_lockout,
    check_req10_log_exposure,
    check_req11_segmentation,
    check_req11_unpatched_cves,
)

logger = logging.getLogger(__name__)


@dataclass
class PCIScanResult:
    """Complete PCI scan result."""
    target: str
    findings: List[PCICheck]
    overall_status: str  # PASS / FAIL / WARNING


async def run_pci_scan_for_target(
    target: str,
    open_ports: List[int],
    vulnerabilities: Optional[List[dict]] = None,
    zap_alerts: Optional[List[dict]] = None,
) -> PCIScanResult:
    """
    Run all PCI DSS checks for a single target.

    Args:
        target: Hostname or IP address
        open_ports: List of open port numbers (from Nmap scan)
        vulnerabilities: List of vulnerability dicts (from NetSec/AppSec scan)
        zap_alerts: ZAP alert dicts for web checks

    Returns:
        PCIScanResult with all findings
    """
    findings: List[PCICheck] = []
    vulns = vulnerabilities or []
    alerts = zap_alerts or []

    logger.info("Starting PCI scan for target: %s (ports=%s)", target, open_ports[:30])

    # ── Checks synchrones (instantanés) ──────────────────────────────────────
    findings.extend(check_req1_open_ports(target, open_ports))
    findings.extend(check_req2_insecure_protocols(target, open_ports))
    findings.extend(check_req3_exposed_databases(target, open_ports))
    findings.extend(check_req5_antimalware(target, open_ports))
    findings.extend(check_req7_admin_exposure(target, open_ports))
    findings.extend(check_req10_log_exposure(target, open_ports))
    findings.extend(check_req11_segmentation(target, open_ports))
    if alerts:
        findings.extend(check_req6_zap_findings(target, alerts))
    if vulns:
        findings.extend(check_req11_unpatched_cves(
            target, vulns, cvss_threshold=settings.PCI_CVSS_FAIL_THRESHOLD
        ))

    # ── Checks async — tous lancés en parallèle ───────────────────────────────
    https_port = next((p for p in (443, 8443) if p in open_ports), None)
    web_port   = next((p for p in (443, 8443, 80, 8080) if p in open_ports), None)
    cred_port  = next((p for p in (80, 443, 8080, 8443) if p in open_ports), None)

    if not https_port and (80 in open_ports or 8080 in open_ports):
        findings.append(PCICheck(
            requirement_id="4.2.1",
            requirement_title="Cryptographie forte pour le PAN en transit",
            status="FAIL",
            target_host=target, target_port=80,
            evidence="HTTPS non détecté — seul HTTP est disponible sur cet hôte",
            recommendation="Déployer TLS/HTTPS et désactiver HTTP pour toutes les données sensibles.",
        ))

    async_tasks = []
    task_labels = []

    if cred_port:
        async_tasks.append(check_req2_default_credentials(target, cred_port))
        task_labels.append("req2_creds")
    if https_port:
        async_tasks.append(check_req4_tls(target, https_port))
        task_labels.append("req4_tls")
        async_tasks.append(check_req4_cipher_suites(target, https_port))
        task_labels.append("req4_ciphers")
    if web_port:
        async_tasks.append(check_req6_security_headers(target, web_port))
        task_labels.append("req6_headers")
        async_tasks.append(check_req8_account_lockout(target, web_port))
        task_labels.append("req8_lockout")
    async_tasks.append(check_req8_auth(target, open_ports))
    task_labels.append("req8_auth")

    results = await asyncio.gather(*async_tasks, return_exceptions=True)
    for label, result in zip(task_labels, results):
        if isinstance(result, Exception):
            logger.warning("PCI check %s failed for %s: %s", label, target, result)
        elif isinstance(result, list):
            findings.extend(result)

    # Compute overall status
    if any(f.status == "FAIL" for f in findings):
        overall = "FAIL"
    elif any(f.status == "WARNING" for f in findings):
        overall = "WARNING"
    else:
        overall = "PASS"

    logger.info(
        "PCI scan complete for %s: %d findings, overall=%s",
        target, len(findings), overall
    )
    return PCIScanResult(target=target, findings=findings, overall_status=overall)


async def run_pci_scan_multi(
    targets: List[str],
    port_data: Optional[dict[str, List[int]]] = None,
    vuln_data: Optional[dict[str, List[dict]]] = None,
    zap_data: Optional[dict[str, List[dict]]] = None,
) -> List[PCIScanResult]:
    """
    Run PCI scan for multiple targets concurrently.

    Args:
        targets: List of hostnames/IPs
        port_data: Mapping of target → open ports
        vuln_data: Mapping of target → vulnerability list
        zap_data: Mapping of target → ZAP alerts

    Returns:
        List of PCIScanResult, one per target
    """
    port_data = port_data or {}
    vuln_data = vuln_data or {}
    zap_data = zap_data or {}

    tasks = [
        run_pci_scan_for_target(
            target=t,
            open_ports=port_data.get(t, []),
            vulnerabilities=vuln_data.get(t),
            zap_alerts=zap_data.get(t),
        )
        for t in targets
    ]
    return await asyncio.gather(*tasks, return_exceptions=False)
