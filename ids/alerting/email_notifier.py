"""SMTP email notifier with TLS, header-injection protection, and throttling."""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
import time
from email.message import EmailMessage
from typing import Any

logger = logging.getLogger(__name__)


def _sanitize_header(val: str) -> str:
    return val.replace("\r", " ").replace("\n", " ").strip()


class EmailNotifier:
    """Sends alert notifications over SMTP with TLS."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self._last_sent: dict[str, float] = {}

    def _can_send(self, key: str) -> bool:
        min_interval = float(self.cfg.get("min_interval_seconds", 0))
        if min_interval <= 0:
            return True
        now = time.monotonic()
        last = self._last_sent.get(key)
        if last is not None and (now - last) < min_interval:
            return False
        self._last_sent[key] = now
        return True

    def _build_message(self, alert: dict[str, Any]) -> EmailMessage:
        recipients = [
            _sanitize_header(str(r))
            for r in (self.cfg.get("recipients") or [])
            if str(r).strip()
        ]
        if not recipients:
            raise ValueError("No email recipients configured.")

        msg = EmailMessage()
        severity = _sanitize_header(str(alert.get("severity", "medium")).upper())
        rule_name = _sanitize_header(str(alert.get("rule_name", "IDS Alert")))
        msg["Subject"] = f"[IDS {severity}] {rule_name} from {_sanitize_header(str(alert.get('source_ip', 'unknown')))}"
        msg["From"] = _sanitize_header(str(self.cfg.get("from_addr", "ids-alerts@localhost")))
        msg["To"] = ", ".join(recipients)

        mitre_lines = "\n".join(
            f"  - {m.get('technique_id')} ({m.get('technique_name')}) [{m.get('tactic')}] {m.get('url')}"
            for m in (alert.get("mitre_attack") or [])
        ) or "  - None"

        body = (
            f"IDS Security Alert\n"
            f"==================\n"
            f"Alert ID:    {alert.get('alert_id')}\n"
            f"Timestamp:   {alert.get('timestamp')}\n"
            f"Severity:    {severity}\n"
            f"Rule:        {alert.get('rule_name')} ({alert.get('rule_id')})\n"
            f"Source IP:   {alert.get('source_ip')}\n"
            f"Destination: {alert.get('destination')}\n"
            f"MITRE ATT&CK:\n{mitre_lines}\n\n"
            f"Raw Log Excerpt:\n{alert.get('raw_log_excerpt', '')}\n"
        )
        msg.set_content(body)
        return msg

    def _send_sync(self, msg: EmailMessage) -> None:
        host = str(self.cfg.get("smtp_host", "localhost"))
        port = int(self.cfg.get("smtp_port", 587))
        use_tls = bool(self.cfg.get("use_tls", True))
        timeout = float(self.cfg.get("timeout_seconds", 15))
        username = str(self.cfg.get("username") or "")
        password = str(self.cfg.get("password") or "")

        ctx = ssl.create_default_context()
        if port == 465 and use_tls:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                if use_tls:
                    server.starttls(context=ctx)
                if username and password:
                    server.login(username, password)
                server.send_message(msg)

    async def send(self, alert: dict[str, Any]) -> bool:
        """Send an email alert asynchronously via thread pool."""
        key = f"{alert.get('rule_id')}:{alert.get('source_ip')}"
        if not self._can_send(key):
            logger.debug("Email alert throttled by min_interval_seconds", extra={"key": key})
            return False

        msg = self._build_message(alert)
        await asyncio.to_thread(self._send_sync, msg)
        logger.info("Sent email alert", extra={"alert_id": alert.get("alert_id")})
        return True
