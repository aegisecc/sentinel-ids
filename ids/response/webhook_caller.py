"""Secure custom webhook caller for automated incident response."""

from __future__ import annotations

import ipaddress
import logging
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


class WebhookCaller:
    """Posts IDS alert payloads to user-defined HTTPS (or explicit HTTP) endpoints."""

    def __init__(self, cfg: dict[str, Any], http_client: httpx.AsyncClient | None = None) -> None:
        self.cfg = cfg
        self._client = http_client

    @staticmethod
    def validate_url(url: str, allow_http: bool = False) -> str:
        parsed = urlparse(url.strip())
        allowed_schemes = ("https", "http") if allow_http else ("https",)
        if parsed.scheme not in allowed_schemes or not parsed.netloc:
            raise ValueError(
                f"Webhook URL must use {'https or http' if allow_http else 'https'} scheme."
            )

        hostname = parsed.hostname or ""
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if ip_obj.is_link_local or ip_obj.is_multicast:
                raise ValueError(f"Blocked unsafe webhook target IP: {ip_obj}")
        except ValueError as exc:
            if "Blocked unsafe webhook target IP" in str(exc):
                raise
        return url.strip()

    async def post_alert(
        self,
        alert: dict[str, Any],
        url_override: str | None = None,
        extra_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """POST alert JSON payload to configured webhook URL."""
        raw_url = str(url_override or self.cfg.get("url") or "")
        allow_http = bool(self.cfg.get("allow_http", False))
        url = self.validate_url(raw_url, allow_http=allow_http)
        timeout = float(self.cfg.get("timeout_seconds", 10))

        payload = dict(alert)
        if extra_payload:
            payload.update(extra_payload)

        if self._client is not None:
            resp = await self._client.post(url, json=payload, timeout=timeout)
            resp.raise_for_status()
            status_code = resp.status_code
        else:
            async with httpx.AsyncClient(verify=True, timeout=timeout) as client:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                status_code = resp.status_code

        return {"status_code": status_code, "url_host": urlparse(url).netloc}
