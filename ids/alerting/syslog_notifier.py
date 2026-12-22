"""Local and remote syslog alert forwarding with CRLF injection sanitization."""

from __future__ import annotations

import asyncio
import json
import logging
import logging.handlers
import socket
from typing import Any

logger = logging.getLogger(__name__)

_FACILITY_MAP = {
    "user": logging.handlers.SysLogHandler.LOG_USER,
    "local0": logging.handlers.SysLogHandler.LOG_LOCAL0,
    "local1": logging.handlers.SysLogHandler.LOG_LOCAL1,
    "local2": logging.handlers.SysLogHandler.LOG_LOCAL2,
    "local3": logging.handlers.SysLogHandler.LOG_LOCAL3,
    "local4": logging.handlers.SysLogHandler.LOG_LOCAL4,
    "local5": logging.handlers.SysLogHandler.LOG_LOCAL5,
    "local6": logging.handlers.SysLogHandler.LOG_LOCAL6,
    "local7": logging.handlers.SysLogHandler.LOG_LOCAL7,
}


def _sanitize_syslog_value(val: Any) -> str:
    return str(val).replace("\r", " ").replace("\n", " ").replace("\x00", "")


class SyslogNotifier:
    """Forwards IDS alerts to local (/dev/log) or remote UDP/TCP syslog."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg

    def format_message(self, alert: dict[str, Any]) -> str:
        payload = {
            "alert_id": _sanitize_syslog_value(alert.get("alert_id")),
            "severity": _sanitize_syslog_value(alert.get("severity")),
            "rule_name": _sanitize_syslog_value(alert.get("rule_name")),
            "source_ip": _sanitize_syslog_value(alert.get("source_ip")),
            "destination": _sanitize_syslog_value(alert.get("destination")),
            "mitre_attack": [
                _sanitize_syslog_value(m.get("technique_id"))
                for m in (alert.get("mitre_attack") or [])
            ],
            "raw_log_excerpt": _sanitize_syslog_value(str(alert.get("raw_log_excerpt", ""))[:300]),
        }
        return f"ids-alert: {json.dumps(payload, ensure_ascii=False)}"

    def _send_sync(self, msg: str) -> None:
        mode = str(self.cfg.get("mode", "udp")).lower()
        facility_name = str(self.cfg.get("facility", "local4")).lower()
        facility = _FACILITY_MAP.get(facility_name, logging.handlers.SysLogHandler.LOG_LOCAL4)

        if mode == "local":
            address: str | tuple[str, int] = str(self.cfg.get("address", "/dev/log"))
            socktype = socket.SOCK_DGRAM
        elif mode == "tcp":
            address = (str(self.cfg.get("host", "127.0.0.1")), int(self.cfg.get("port", 514)))
            socktype = socket.SOCK_STREAM
        else:
            address = (str(self.cfg.get("host", "127.0.0.1")), int(self.cfg.get("port", 514)))
            socktype = socket.SOCK_DGRAM

        handler = logging.handlers.SysLogHandler(address=address, facility=facility, socktype=socktype)
        try:
            record = logging.LogRecord(
                name="ids.syslog",
                level=logging.WARNING,
                pathname=__file__,
                lineno=0,
                msg=msg,
                args=(),
                exc_info=None,
            )
            handler.emit(record)
        finally:
            handler.close()

    async def send(self, alert: dict[str, Any]) -> bool:
        """Forward alert to syslog asynchronously."""
        msg = self.format_message(alert)
        await asyncio.to_thread(self._send_sync, msg)
        logger.info("Forwarded alert to syslog", extra={"alert_id": alert.get("alert_id")})
        return True
