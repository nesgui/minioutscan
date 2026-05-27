# minioutscan/scanner/web_scanner.py
"""Web application scanner using OWASP ZAP REST API."""

import logging
import time
from dataclasses import dataclass, field
from typing import List, Optional

import httpx
from zapv2 import ZAPv2

from config import settings

logger = logging.getLogger(__name__)

# ZAP risk level mapping
ZAP_RISK_MAP = {
    "0": "INFO",
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
}

# OWASP Top 10 2021 categories
OWASP_TOP10_ALERTS = {
    "SQL Injection": "A03:2021",
    "Blind SQL Injection": "A03:2021",
    "Cross Site Scripting (Reflected)": "A03:2021",
    "Cross Site Scripting (Persistent)": "A03:2021",
    "Absence of Anti-CSRF Tokens": "A01:2021",
    "Content Security Policy (CSP) Header Not Set": "A05:2021",
    "Missing Anti-clickjacking Header": "A05:2021",
    "X-Content-Type-Options Header Missing": "A05:2021",
    "Insecure HTTP Method": "A01:2021",
    "Server Leaks Information via 'X-Powered-By' HTTP Response Header": "A05:2021",
    "Directory Browsing": "A01:2021",
    "Vulnerable JS Library": "A06:2021",
    "Remote Code Execution": "A03:2021",
    "Path Traversal": "A01:2021",
    "LDAP Injection": "A03:2021",
    "XML External Entity Attack": "A05:2021",
}


@dataclass
class ZAPAlert:
    """A single alert from OWASP ZAP."""
    alert_id: str
    alert: str
    risk: str
    confidence: str
    description: str
    url: str
    param: Optional[str]
    attack: Optional[str]
    evidence: Optional[str]
    solution: str
    reference: str
    cwe_id: Optional[int]
    wasc_id: Optional[int]
    owasp_category: Optional[str]
    mapped_cve: Optional[str] = None


@dataclass
class WebScanResult:
    """Result of a ZAP web application scan."""
    target_url: str
    alerts: List[ZAPAlert] = field(default_factory=list)
    spider_urls_found: int = 0
    scan_duration_seconds: float = 0.0


class WebScanner:
    """OWASP ZAP-based web application scanner."""

    def __init__(self) -> None:
        # Une barre finale casse les URLs (...:8080//JSON/…) avec certains clients.
        self._zap_url = settings.ZAP_API_URL.rstrip("/")
        self._api_key = settings.ZAP_API_KEY
        self._zap: Optional[ZAPv2] = None

    def _get_zap(self) -> ZAPv2:
        """Lazy-initialize the ZAP client."""
        if self._zap is None:
            self._zap = ZAPv2(
                apikey=self._api_key,
                proxies={"http": self._zap_url, "https": self._zap_url},
            )
        return self._zap

    def scan_url(self, target_url: str, max_spider_duration: int = 120) -> WebScanResult:
        """
        Run a full ZAP spider + active scan on the target URL.

        Args:
            target_url: Full URL to scan (e.g. 'https://example.com')
            max_spider_duration: Max time in seconds for the spider phase

        Returns:
            WebScanResult with all alerts
        """
        start_time = time.time()
        logger.info("Starting ZAP scan on: %s", target_url)
        zap = self._get_zap()

        try:
            # Open the target in ZAP
            zap.urlopen(target_url)
            time.sleep(2)

            # Spider phase
            spider_id = zap.spider.scan(target_url, apikey=self._api_key)
            logger.info("ZAP spider started (ID=%s)", spider_id)
            urls_found = self._wait_for_spider(zap, spider_id, max_spider_duration)

            # Active scan phase
            scan_id = zap.ascan.scan(target_url, apikey=self._api_key)
            logger.info("ZAP active scan started (ID=%s)", scan_id)
            self._wait_for_active_scan(zap, scan_id)

            # Collect alerts
            raw_alerts = zap.core.alerts(baseurl=target_url)
            alerts = [self._parse_alert(a) for a in raw_alerts]

            duration = time.time() - start_time
            logger.info(
                "ZAP scan complete: %d alerts found in %.1fs",
                len(alerts), duration,
            )
            return WebScanResult(
                target_url=target_url,
                alerts=alerts,
                spider_urls_found=urls_found,
                scan_duration_seconds=duration,
            )

        except Exception as exc:
            logger.error("ZAP scan failed for %s: %s", target_url, exc)
            raise

    def _wait_for_spider(self, zap: ZAPv2, spider_id: str, timeout: int) -> int:
        """Poll until spider completes or timeout. Returns number of URLs found."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            progress = int(zap.spider.status(spider_id))
            if progress >= 100:
                break
            logger.debug("Spider progress: %d%%", progress)
            time.sleep(3)

        urls = zap.spider.results(spider_id)
        logger.info("Spider found %d URLs", len(urls))
        return len(urls)

    def _wait_for_active_scan(self, zap: ZAPv2, scan_id: str, timeout: int = 3600) -> None:
        """Poll until active scan completes."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            progress = int(zap.ascan.status(scan_id))
            logger.debug("Active scan progress: %d%%", progress)
            if progress >= 100:
                break
            time.sleep(5)

    def _parse_alert(self, raw: dict) -> ZAPAlert:
        """Convert raw ZAP alert dict to ZAPAlert dataclass."""
        risk_str = ZAP_RISK_MAP.get(str(raw.get("riskcode", "0")), "INFO")
        alert_name = raw.get("alert", "")
        owasp_cat = OWASP_TOP10_ALERTS.get(alert_name)

        cwe = raw.get("cweid")
        wasc = raw.get("wascid")

        return ZAPAlert(
            alert_id=raw.get("alertRef", ""),
            alert=alert_name,
            risk=risk_str,
            confidence=raw.get("confidence", ""),
            description=raw.get("description", ""),
            url=raw.get("url", ""),
            param=raw.get("param") or None,
            attack=raw.get("attack") or None,
            evidence=raw.get("evidence") or None,
            solution=raw.get("solution", ""),
            reference=raw.get("reference", ""),
            cwe_id=int(cwe) if cwe and cwe != "0" else None,
            wasc_id=int(wasc) if wasc and wasc != "0" else None,
            owasp_category=owasp_cat,
        )

    def check_zap_health(self) -> bool:
        """Return True if ZAP is reachable and the API key is accepted.

        Plusieurs tentatives : le daemon ZAP (JVM) peut mettre ~1–2 min à écouter sur 8080.
        """
        url = f"{self._zap_url.rstrip('/')}/JSON/core/view/version/"
        max_attempts = 6
        pause_s = 4
        for attempt in range(1, max_attempts + 1):
            try:
                resp = httpx.get(
                    url,
                    params={"apikey": self._api_key},
                    timeout=15,
                )
                if resp.status_code == 200:
                    if attempt > 1:
                        logger.info("ZAP joignable après %d tentative(s)", attempt)
                    return True
                logger.warning(
                    "ZAP health %s/%s: HTTP %s — URL %s",
                    attempt,
                    max_attempts,
                    resp.status_code,
                    self._zap_url,
                )
            except Exception as exc:
                logger.warning(
                    "ZAP health %s/%s: %s — URL %s",
                    attempt,
                    max_attempts,
                    exc,
                    self._zap_url,
                )
            if attempt < max_attempts:
                time.sleep(pause_s)
        return False


# Module-level singleton
web_scanner = WebScanner()
