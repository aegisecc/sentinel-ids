"""PagerDuty Events API v2 notifier for critical severity alerts."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

_PD_SEVERITY_MAP = {
    "low": "info",
    "medium": "warning",
    "high": "error",
    "critical": "critical",
}


class PagerDutyNotifier:
    """Triggers PagerDuty incidents via Events API v2."""

    def __init__(self, cfg: dict[str, Any], http_client: httpx.AsyncClient | None = None) -> None:
        self.cfg = cfg
        self._client = http_client

    def build_payload(self, alert: dict[str, Any]) -> dict[str, Any]:
        routing_key = str(self.cfg.get("routing_key") or "")
        if not routing_key:
            raise ValueError("PagerDuty routing_key is required.")

        sev = str(alert.get("severity", "critical")).lower()
        return {
            "routing_key": routing_key,
            "event_action": "trigger",
            "dedup_key": str(alert.get("alert_id")),
            "payload": {
                "summary": (
                    f"[IDS {sev.upper()}] {alert.get('rule_name')} "
                    f"from {alert.get('source_ip')}"
                )[:1024],
                "timestamp": alert.get("timestamp"),
                "source": str(alert.get("destination", "ids-sensor")),
                "severity": _PD_SEVERITY_MAP.get(sev, "critical"),
                "component": "log-based-ids",
                "group": str(alert.get("rule_key") or alert.get("rule_id")),
                "custom_details": {
                    "alert_id": alert.get("alert_id"),
                    "source_ip": alert.get("source_ip"),
                    "destination": alert.get("destination"),
                    "mitre_attack": alert.get("mitre_attack"),
                    "raw_log_excerpt": alert.get("raw_log_excerpt"),
                },
            },
        }

    async def send(self, alert: dict[str, Any]) -> bool:
        """Send trigger event to PagerDuty Events API v2."""
        events_url = str(self.cfg.get("events_url", "https://events.pagerduty.com/v2/enqueue"))
        parsed = urlparse(events_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("PagerDuty events_url must be a valid https:// URL.")

        payload = self.build_payload(alert)
        timeout = float(self.cfg.get("timeout_seconds", 10))

        if self._client is not None:
            resp = await self._client.post(events_url, json=payload, timeout=timeout)
            resp.raise_for_status()
        else:
            async with httpx.AsyncClient(verify=True, timeout=timeout) as client:
                resp = await client.post(events_url, json=payload)
                resp.raise_for_status()

        logger.info("Sent PagerDuty alert", extra={"alert_id": alert.get("alert_id")})
        return True
