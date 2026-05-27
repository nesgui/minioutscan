# minioutscan/scanner/cpe_matcher.py
"""
CPE → CVE matching via grype.

Converts CPE strings detected by Nmap into a CycloneDX SBOM,
feeds it to grype, and returns structured CVE findings.
"""

import json
import logging
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Grype timeout per scan (seconds). Includes first-run DB download (~200 MB).
GRYPE_TIMEOUT = 300


@dataclass
class CpeVulnFinding:
    """A CVE finding returned by grype for a specific CPE."""
    cve_id: str
    severity: str                    # CRITICAL / HIGH / MEDIUM / LOW / INFO / UNKNOWN
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    description: Optional[str]
    fix_versions: List[str] = field(default_factory=list)
    # Original CPE components (from the SBOM component we built)
    artifact_name: str = ""
    artifact_version: str = ""


# ── CPE normalisation ──────────────────────────────────────────────────────────

def _normalize_cpe(cpe: str) -> str:
    """
    Convert CPE 2.2 (cpe:/a:vendor:product:version) to
    CPE 2.3 (cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*).
    Already-2.3 strings are returned unchanged.
    """
    cpe = cpe.strip()
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if cpe.startswith("cpe:/"):
        # e.g. cpe:/a:apache:http_server:2.4.51  →  parts = ['a', 'apache', 'http_server', '2.4.51']
        parts = cpe[5:].split(":")
        while len(parts) < 11:
            parts.append("*")
        return "cpe:2.3:" + ":".join(parts[:11])
    return cpe


def _cpe_to_name_version(cpe23: str) -> Tuple[str, str]:
    """Extract (product_name, version) from a CPE 2.3 string."""
    parts = cpe23.split(":")
    name = parts[4] if len(parts) > 4 else "unknown"
    version = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else "*"
    return name, version


# ── SBOM builder ──────────────────────────────────────────────────────────────

def _build_sbom(services) -> Tuple[dict, Dict[str, str]]:
    """
    Build a minimal CycloneDX 1.4 SBOM from a list of ServiceInfo objects.

    Returns:
        (sbom_dict, cpe23_to_original) mapping normalized CPE 2.3 → original CPE string
    """
    components = []
    seen: set = set()
    cpe23_to_original: Dict[str, str] = {}

    for svc in services:
        if not svc.cpe:
            continue
        cpe23 = _normalize_cpe(svc.cpe)
        if cpe23 in seen:
            continue
        seen.add(cpe23)
        cpe23_to_original[cpe23] = svc.cpe

        name, version = _cpe_to_name_version(cpe23)
        components.append({
            "type": "library",
            "name": name,
            "version": version,
            "cpe": cpe23,
        })

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "components": components,
    }
    return sbom, cpe23_to_original


# ── Grype output parser ───────────────────────────────────────────────────────

def _parse_grype_output(output: dict) -> List[CpeVulnFinding]:
    """Parse grype JSON output into a list of CpeVulnFinding objects."""
    findings: List[CpeVulnFinding] = []

    for match in output.get("matches", []):
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})

        cve_id = vuln.get("id", "")
        # Only keep CVE IDs; grype can also return GHSA, ELSA, etc.
        if not cve_id.startswith("CVE-"):
            continue

        # CVSS: prefer v3.x, fall back to v2
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        for cvss in vuln.get("cvss", []):
            ver = str(cvss.get("version", ""))
            if ver.startswith("3"):
                cvss_score = cvss.get("metrics", {}).get("baseScore")
                cvss_vector = cvss.get("vector")
                break
        if cvss_score is None:
            for cvss in vuln.get("cvss", []):
                cvss_score = cvss.get("metrics", {}).get("baseScore")
                cvss_vector = cvss.get("vector")
                break

        # Fix versions
        fix_versions: List[str] = []
        fix = vuln.get("fix", {})
        if isinstance(fix.get("versions"), list):
            fix_versions = [str(v) for v in fix["versions"]]

        findings.append(CpeVulnFinding(
            cve_id=cve_id,
            severity=str(vuln.get("severity", "Unknown")).upper(),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            description=vuln.get("description"),
            fix_versions=fix_versions,
            artifact_name=artifact.get("name", ""),
            artifact_version=artifact.get("version", ""),
        ))

    return findings


# ── Public API ────────────────────────────────────────────────────────────────

def build_cpe_host_index(all_hosts) -> Dict[Tuple[str, str], List[Tuple[str, object]]]:
    """
    Build a lookup table: (artifact_name, artifact_version) → [(host_ip, service), ...]

    This maps grype's artifact info back to the specific hosts/services that have
    the matching CPE, so we can create one Vulnerability record per host.
    """
    index: Dict[Tuple[str, str], List[Tuple[str, object]]] = defaultdict(list)
    for host in all_hosts:
        for svc in host.services:
            if not svc.cpe:
                continue
            cpe23 = _normalize_cpe(svc.cpe)
            name, version = _cpe_to_name_version(cpe23)
            index[(name, version)].append((host.ip, svc))
    return dict(index)


def match_cpes_to_cves(all_hosts) -> List[CpeVulnFinding]:
    """
    Run grype on CPEs detected across all scanned hosts and return CVE findings.

    Args:
        all_hosts: List of ScannedHost objects from network_scanner.

    Returns:
        List of CpeVulnFinding. Empty list if grype is unavailable or no CPEs found.
    """
    # Flatten all services across all hosts
    all_services = [svc for host in all_hosts for svc in host.services if svc.cpe]
    if not all_services:
        logger.info("CPE matcher: no CPEs detected — skipping grype")
        return []

    sbom, _ = _build_sbom(all_services)
    if not sbom["components"]:
        logger.info("CPE matcher: no unique CPEs to match")
        return []

    sbom_json = json.dumps(sbom)
    logger.info(
        "CPE matcher: running grype on %d unique CPEs from %d services",
        len(sbom["components"]), len(all_services),
    )

    try:
        result = subprocess.run(
            ["grype", "sbom:-", "-o", "json", "--quiet"],
            input=sbom_json.encode(),
            capture_output=True,
            timeout=GRYPE_TIMEOUT,
        )
    except FileNotFoundError:
        logger.warning("CPE matcher: grype binary not found — matching skipped")
        return []
    except subprocess.TimeoutExpired:
        logger.error("CPE matcher: grype timed out after %ds", GRYPE_TIMEOUT)
        return []
    except Exception as exc:
        logger.error("CPE matcher: unexpected error: %s", exc)
        return []

    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")[:800]
        logger.error("CPE matcher: grype exited %d — %s", result.returncode, stderr)
        return []

    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        logger.error("CPE matcher: failed to parse grype JSON output: %s", exc)
        return []

    findings = _parse_grype_output(output)
    logger.info("CPE matcher: grype returned %d CVE matches", len(findings))
    return findings
