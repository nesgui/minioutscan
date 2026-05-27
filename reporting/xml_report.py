# minioutscan/reporting/xml_report.py
"""Structured XML report generation using lxml."""

import json
import logging
from datetime import datetime, timezone
from typing import List

from lxml import etree

from models.scan import Scan
from models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)


def _txt(parent, tag: str, text: str | None) -> etree._Element:
    el = etree.SubElement(parent, tag)
    el.text = str(text) if text is not None else ""
    return el


def _build_agent_xml(root: etree._Element, payload: dict) -> None:
    """Append <agent_data> section to the XML root."""
    agent_el = etree.SubElement(root, "agent_data")

    # Endpoint info
    ep = etree.SubElement(agent_el, "endpoint")
    _txt(ep, "hostname",        payload.get("hostname"))
    _txt(ep, "os",              payload.get("os"))
    _txt(ep, "os_version",      payload.get("os_version"))
    _txt(ep, "machine",         payload.get("machine"))
    _txt(ep, "processor",       payload.get("processor"))
    _txt(ep, "collection_time", payload.get("collection_time"))

    ips_el = etree.SubElement(ep, "ip_addresses")
    for ip in (payload.get("ip_addresses") or []):
        _txt(ips_el, "ip", str(ip))

    ports_el = etree.SubElement(ep, "tcp_listen_ports")
    for p in sorted(payload.get("tcp_listen_ports") or []):
        _txt(ports_el, "port", str(p))

    # Patches
    patches_el = etree.SubElement(agent_el, "patches",
                                   attrib={"count": str(len(payload.get("missing_patches") or []))})
    for p in (payload.get("missing_patches") or []):
        pe = etree.SubElement(patches_el, "patch")
        _txt(pe, "kb_id",        p.get("kb_id"))
        _txt(pe, "description",  p.get("description"))
        _txt(pe, "installed_on", p.get("installed_on"))
        if p.get("cve_id"):
            _txt(pe, "cve_id", p["cve_id"])

    # Recent updates
    recent = payload.get("recent_system_updates") or []
    if recent:
        ru_el = etree.SubElement(agent_el, "recent_updates", attrib={"count": str(len(recent))})
        for line in recent:
            _txt(ru_el, "update", str(line))

    # Software
    software_el = etree.SubElement(agent_el, "installed_software",
                                    attrib={"count": str(len(payload.get("installed_software") or []))})
    for s in (payload.get("installed_software") or []):
        se = etree.SubElement(software_el, "software")
        _txt(se, "name",    s.get("name"))
        _txt(se, "version", s.get("version"))

    # Services
    services = payload.get("active_services") or []
    if services:
        svc_el = etree.SubElement(agent_el, "active_services", attrib={"count": str(len(services))})
        for svc in services:
            _txt(svc_el, "service", str(svc))

    # Accounts
    accounts = payload.get("local_accounts") or []
    if accounts:
        acc_el = etree.SubElement(agent_el, "local_accounts", attrib={"count": str(len(accounts))})
        for acc in accounts:
            _txt(acc_el, "account", str(acc))

    # Compliance findings
    findings = payload.get("compliance_findings") or []
    cf_el = etree.SubElement(agent_el, "compliance_findings",
                              attrib={"count": str(len(findings))})
    for f in (findings if isinstance(findings, list) else []):
        fe = etree.SubElement(cf_el, "finding")
        _txt(fe, "title",       f.get("title"))
        _txt(fe, "category",    f.get("category"))
        _txt(fe, "severity",    f.get("severity"))
        _txt(fe, "description", f.get("description"))


def generate_xml_report(scan: Scan, vulnerabilities: List[Vulnerability]) -> bytes:
    root = etree.Element("scan", attrib={
        "id":        str(scan.id),
        "type":      scan.scan_type.value,
        "status":    scan.status.value,
        "generated": datetime.now(timezone.utc).isoformat(),
    })

    # Metadata
    meta = etree.SubElement(root, "metadata")
    _txt(meta, "scan_id",        str(scan.id))
    _txt(meta, "scan_type",      scan.scan_type.value)
    _txt(meta, "status",         scan.status.value)
    scan_date = scan.finished_at or scan.created_at
    _txt(meta, "scan_date",      scan_date.isoformat() if scan_date else "")
    _txt(meta, "total_findings", str(len(vulnerabilities)))

    summary = etree.SubElement(meta, "severity_summary")
    sev_counts: dict[str, int] = {}
    for v in vulnerabilities:
        sev_counts[v.severity.value] = sev_counts.get(v.severity.value, 0) + 1
    for sev, count in sorted(sev_counts.items()):
        etree.SubElement(summary, "severity", attrib={"level": sev, "count": str(count)})

    # Agent data
    if scan.scan_type.value.lower() == "agent" and scan.raw_result:
        try:
            payload = json.loads(scan.raw_result) if isinstance(scan.raw_result, str) else scan.raw_result
            if isinstance(payload, dict):
                _build_agent_xml(root, payload)
        except Exception as exc:
            logger.warning("XML: impossible de lire raw_result agent: %s", exc)

    # Vulnerability findings grouped by host
    host_map: dict[str, List[Vulnerability]] = {}
    for v in vulnerabilities:
        key = v.target_host or "unknown"
        host_map.setdefault(key, []).append(v)

    targets_el = etree.SubElement(root, "targets")
    for host, host_vulns in sorted(host_map.items()):
        target_el = etree.SubElement(targets_el, "target", attrib={"host": host})
        findings_el = etree.SubElement(target_el, "findings", attrib={"count": str(len(host_vulns))})

        for v in host_vulns:
            finding = etree.SubElement(findings_el, "finding", attrib={"id": str(v.id)})
            _txt(finding, "cve_id",   v.cve_id or "")
            _txt(finding, "title",    v.title or "")
            _txt(finding, "severity", v.severity.value)
            _txt(finding, "status",   v.status.value)
            _txt(finding, "source",   v.source or "")

            scores = etree.SubElement(finding, "scores")
            if v.cvss_score is not None:
                _txt(scores, "cvss", str(v.cvss_score))
                if v.cvss_vector:
                    _txt(scores, "cvss_vector", v.cvss_vector)
            if v.epss_score is not None:
                _txt(scores, "epss", str(v.epss_score))
            if v.final_score is not None:
                _txt(scores, "final_score", str(v.final_score))

            location = etree.SubElement(finding, "location")
            _txt(location, "host", v.target_host or "")
            if v.target_port:
                _txt(location, "port", str(v.target_port))
            if v.target_service:
                _txt(location, "service", v.target_service)

            if v.description:
                _txt(finding, "description", v.description[:500])
            if v.solution:
                _txt(finding, "solution", v.solution[:300])

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")
