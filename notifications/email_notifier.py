# minioutscan/notifications/email_notifier.py
"""Async email notifications using aiosmtplib."""

import logging
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import List, Optional

import aiosmtplib

from config import settings

logger = logging.getLogger(__name__)


class EmailNotifier:
    """Sends alert emails via SMTP using aiosmtplib."""

    def __init__(self) -> None:
        self._host = settings.SMTP_HOST
        self._port = settings.SMTP_PORT
        self._user = settings.SMTP_USER
        self._password = settings.SMTP_PASSWORD
        self._from = settings.SMTP_FROM
        self._use_tls = settings.SMTP_TLS

    async def send_alert(
        self,
        subject: str,
        body: str,
        recipients: Optional[List[str]] = None,
        html_body: Optional[str] = None,
    ) -> bool:
        """
        Send an alert email.

        Args:
            subject: Email subject line
            body: Plain text body
            recipients: List of recipient addresses; defaults to SMTP_USER
            html_body: Optional HTML body

        Returns:
            True if sent successfully, False otherwise
        """
        to_addrs = recipients or [settings.SMTP_USER]

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self._from
        msg["To"] = ", ".join(to_addrs)

        msg.attach(MIMEText(body, "plain"))
        if html_body:
            msg.attach(MIMEText(html_body, "html"))

        try:
            await aiosmtplib.send(
                msg,
                hostname=self._host,
                port=self._port,
                username=self._user,
                password=self._password,
                use_tls=self._use_tls,
            )
            logger.info("Email alert sent: subject='%s', recipients=%s", subject, to_addrs)
            return True
        except Exception as exc:
            logger.error("Failed to send email alert '%s': %s", subject, exc)
            return False

    async def send_vulnerability_alert(
        self,
        cve_id: str,
        severity: str,
        title: str,
        affected_host: str,
        recipients: Optional[List[str]] = None,
    ) -> bool:
        """Send a structured vulnerability alert email."""
        subject = f"[MiniOutscan] {severity} Vulnerability: {cve_id} on {affected_host}"
        body = (
            f"MiniOutscan has detected a new vulnerability:\n\n"
            f"CVE ID:        {cve_id}\n"
            f"Severity:      {severity}\n"
            f"Title:         {title}\n"
            f"Affected Host: {affected_host}\n\n"
            f"Please review and remediate as soon as possible.\n"
            f"\n-- MiniOutscan"
        )
        return await self.send_alert(subject, body, recipients)


# Module-level singleton
email_notifier = EmailNotifier()
