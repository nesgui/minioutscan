# minioutscan/notifications/slack_notifier.py
"""Slack webhook notifications."""

import logging
from typing import Optional

import httpx

from config import settings

logger = logging.getLogger(__name__)


class SlackNotifier:
    """Sends messages to a Slack channel via incoming webhook."""

    def __init__(self) -> None:
        self._webhook_url = settings.SLACK_WEBHOOK_URL

    async def send_message(self, text: str, username: str = "MiniOutscan") -> bool:
        """
        Send a message to the configured Slack webhook.

        Args:
            text: Slack message text (supports mrkdwn)
            username: Bot display name

        Returns:
            True if successful
        """
        if not self._webhook_url:
            logger.debug("Slack webhook not configured; skipping notification")
            return False

        payload = {"text": text, "username": username}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.post(self._webhook_url, json=payload)
            if response.status_code == 200:
                logger.info("Slack message sent successfully")
                return True
            else:
                logger.warning("Slack webhook returned status %d", response.status_code)
                return False
        except Exception as exc:
            logger.error("Slack notification failed: %s", exc)
            return False

    async def send_pci_alert(self, scan_id: int, overall_status: str, fail_count: int) -> bool:
        """Send a PCI scan result alert to Slack."""
        emoji = ":red_circle:" if overall_status == "FAIL" else (
            ":large_yellow_circle:" if overall_status == "WARNING" else ":large_green_circle:"
        )
        text = (
            f"{emoji} *PCI DSS Scan #{scan_id} — {overall_status}*\n"
            f"Findings with FAIL status: {fail_count}\n"
            f"Review the report at your MiniOutscan instance."
        )
        return await self.send_message(text)


# Module-level singleton
slack_notifier = SlackNotifier()
