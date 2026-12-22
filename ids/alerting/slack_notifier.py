"""Slack incoming webhook notifier with formatted alert payloads."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

_SEVERITY_COLORS = {
    "low": "#36a64f",
    "medium": "#ecb22e",
    "high": "#e01e5a",
    "critical": "#9b0000",
}


class SlackNotifier:
    """Sends formatted IDS alert notifications to a Slack webhook."""

    def __init__(self, cfg: dict[str, Any], http_client: httpx.AsyncClient | None = None) -> None:
        self.cfg = cfg
        self._client = http_client

    def _validate_webhook_url(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("Slack webhook_url must be a valid https:// URL.")
        return url

    def build_payload(self, alert: dict[str, Any]) -> dict[str, Any]:
        severity = str(alert.get("severity", "medium")).lower()
        color = _SEVERITY_COLORS.get(severity, "#ecb22e")
        mitre_text = ", ".join(
            f"<{m.get('url')}|{m.get('technique_id')} {m.get('technique_name')}>"
            for m in (alert.get("mitre_attack") or [])
        ) or "N/A"

        return {
            "text": f"[{severity.upper()}] {alert.get('rule_name')} from {alert.get('source_ip')}",
            "attachments": [
                {
                    "color": color,
                    "title": f"IDS Alert: {alert.get('rule_name')}",
                    "fields": [
                        {"title": "Alert ID", "value": str(alert.get("alert_id")), "short": True},
                        {"title": "Severity", "value": severity.upper(), "short": True},
                        {"title": "Source IP", "value": str(alert.get("source_ip")), "short": True},
                        {"title": "Destination", "value": str(alert.get("destination")), "short": True},
                        {"title": "Timestamp", "value": str(alert.get("timestamp")), "short": False},
                        {"title": "MITRE ATT&CK", "value": mitre_text, "short": False},
                        {
                            "title": "Raw Log Excerpt",
                            "value": f"```{str(alert.get('raw_log_excerpt', ''))[:400]}```",
                            "short": False,
                        },
                    ],
                }
            ],
        }

    async def send(self, alert: dict[str, Any]) -> bool:
        """POST formatted alert to Slack webhook."""
        webhook_url = self._validate_webhook_url(str(self.cfg.get("webhook_url") or ""))
        payload = self.build_payload(alert)
        timeout = float(self.cfg.get("timeout_seconds", 10))

        if self._client is not None:
            resp = await self._client.post(webhook_url, json=payload, timeout=timeout)
            resp.raise_for_status()
        else:
            async with httpx.AsyncClient(verify=True, timeout=timeout) as client:
                resp = await client.post(webhook_url, json=payload)
                resp.raise_for_status()

        logger.info("Sent Slack alert", extra={"alert_id": alert.get("alert_id")})
        return True
