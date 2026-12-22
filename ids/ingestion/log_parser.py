"""ECS normalization and parsing for Auth and Web server logs."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote_plus, urlsplit

# Auth log patterns (/var/log/auth.log, /var/log/secure)
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[a-zA-Z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*?TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*"
    r"USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_PAM_FAIL_RE = re.compile(
    r"pam_unix\((?P<service>[^)]+)\):\s*authentication failure;.*?rhost=(?P<ip>\S*)"
    r"(?:.*?user=(?P<user>\S+))?"
)

# Apache / Nginx combined access log pattern
_WEB_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/(?P<http_ver>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
    r'(?:\s+body="(?P<body>[^"]*)")?'
)

# Nginx / Apache error log pattern
_NGINX_ERROR_RE = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+"
    r"(?P<pid>\d+)#(?P<tid>\d+):\s+(?:\*\d+\s+)?(?P<msg>.*?)"
    r"(?:,\s+client:\s+(?P<ip>[^,\s]+))?"
    r"(?:,\s+server:\s+(?P<server>[^,\s]+))?"
    r'(?:,\s+request:\s+"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[^"]+")?'
    r".*$"
)


def _safe_ip(value: str | None) -> str | None:
    if not value or value == "-":
        return None
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _parse_syslog_ts(month: str, day: str, time_str: str) -> str:
    year = datetime.now(timezone.utc).year
    try:
        dt = datetime.strptime(f"{year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def _parse_clf_ts(ts_str: str) -> str:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    return datetime.now(timezone.utc).isoformat()


def _deep_get(doc: dict[str, Any], dotted_key: str) -> Any:
    if dotted_key in doc:
        return doc[dotted_key]
    cur: Any = doc
    for part in dotted_key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _deep_set(doc: dict[str, Any], dotted_key: str, value: Any) -> None:
    if value is None:
        return
    parts = dotted_key.split(".")
    cur = doc
    for part in parts[:-1]:
        if not isinstance(cur.get(part), dict):
            cur[part] = {}
        cur = cur[part]
    cur.setdefault(parts[-1], value)


class LogParser:
    """Normalizes raw or Filebeat/Logstash log documents into ECS format."""

    @staticmethod
    def parse_auth_line(line: str) -> dict[str, Any] | None:
        """Parse a Linux auth.log / secure syslog line into an ECS document."""
        m = _SYSLOG_PREFIX_RE.match(line.strip())
        if not m:
            return None

        ts = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"))
        host = m.group("host")
        process = m.group("process")
        msg = m.group("msg")

        ecs: dict[str, Any] = {
            "@timestamp": ts,
            "event": {
                "kind": "event",
                "category": ["authentication"],
                "original": line.strip(),
            },
            "host": {"name": host},
            "process": {"name": process},
            "message": msg,
        }

        if m_fail := _SSH_FAILED_RE.search(msg):
            ecs["event"]["action"] = "ssh_login"
            ecs["event"]["outcome"] = "failure"
            ecs["event"]["type"] = ["start", "authentication_failure"]
            ecs["user"] = {"name": m_fail.group("user")}
            if ip := _safe_ip(m_fail.group("ip")):
                ecs["source"] = {"ip": ip, "port": int(m_fail.group("port"))}
            return ecs

        if m_inv := _SSH_INVALID_USER_RE.search(msg):
            ecs["event"]["action"] = "ssh_invalid_user"
            ecs["event"]["outcome"] = "failure"
            ecs["user"] = {"name": m_inv.group("user")}
            if ip := _safe_ip(m_inv.group("ip")):
                src: dict[str, Any] = {"ip": ip}
                if m_inv.group("port"):
                    src["port"] = int(m_inv.group("port"))
                ecs["source"] = src
            return ecs

        if m_ok := _SSH_ACCEPTED_RE.search(msg):
            ecs["event"]["action"] = "ssh_login"
            ecs["event"]["outcome"] = "success"
            ecs["user"] = {"name": m_ok.group("user")}
            if ip := _safe_ip(m_ok.group("ip")):
                ecs["source"] = {"ip": ip, "port": int(m_ok.group("port"))}
            return ecs

        if process.startswith("sudo") and (m_sudo := _SUDO_RE.search(msg)):
            ecs["event"]["category"] = ["authentication", "process"]
            ecs["event"]["action"] = "sudo_command"
            ecs["event"]["outcome"] = "success"
            ecs["user"] = {
                "name": m_sudo.group("user"),
                "target": {"name": m_sudo.group("target_user")},
            }
            ecs["process"]["command_line"] = m_sudo.group("command").strip()
            return ecs

        if m_pam := _PAM_FAIL_RE.search(msg):
            ecs["event"]["action"] = "pam_authentication"
            ecs["event"]["outcome"] = "failure"
            ecs["service"] = {"name": m_pam.group("service")}
            if m_pam.group("user"):
                ecs["user"] = {"name": m_pam.group("user")}
            if ip := _safe_ip(m_pam.group("ip")):
                ecs["source"] = {"ip": ip}
            return ecs

        return ecs

    @staticmethod
    def parse_web_line(line: str) -> dict[str, Any] | None:
        """Parse an Apache/Nginx access or error log line into an ECS document."""
        raw = line.strip()
        if m := _WEB_ACCESS_RE.match(raw):
            target = m.group("target")
            split = urlsplit(target)
            decoded_query = unquote_plus(split.query) if split.query else ""
            status_code = int(m.group("status"))
            outcome = "failure" if status_code in (401, 403) else "success"

            ecs: dict[str, Any] = {
                "@timestamp": _parse_clf_ts(m.group("timestamp")),
                "event": {
                    "kind": "event",
                    "category": ["web"],
                    "outcome": outcome,
                    "original": raw,
                },
                "http": {
                    "version": m.group("http_ver"),
                    "request": {
                        "method": m.group("method"),
                    },
                    "response": {
                        "status_code": status_code,
                    },
                },
                "url": {
                    "original": target,
                    "path": split.path,
                    "query": decoded_query or split.query,
                },
            }
            if ip := _safe_ip(m.group("ip")):
                ecs["source"] = {"ip": ip}
            if m.group("user") and m.group("user") != "-":
                ecs["user"] = {"name": m.group("user")}
            if m.group("ua"):
                ecs["user_agent"] = {"original": m.group("ua")}
            if m.group("referrer") and m.group("referrer") != "-":
                ecs["http"]["request"]["referrer"] = m.group("referrer")
            if m.group("bytes") and m.group("bytes") != "-":
                ecs["http"]["response"]["bytes"] = int(m.group("bytes"))
            if m.group("body"):
                ecs["http"]["request"]["body"] = {
                    "content": unquote_plus(m.group("body"))
                }
            return ecs

        if m_err := _NGINX_ERROR_RE.match(raw):
            ecs = {
                "@timestamp": _parse_clf_ts(m_err.group("timestamp")),
                "event": {
                    "kind": "event",
                    "category": ["web"],
                    "outcome": "failure",
                    "original": raw,
                },
                "log": {"level": m_err.group("level")},
                "message": m_err.group("msg").strip(),
            }
            if ip := _safe_ip(m_err.group("ip")):
                ecs["source"] = {"ip": ip}
            if m_err.group("server"):
                ecs["destination"] = {"domain": m_err.group("server")}
            if m_err.group("target"):
                split = urlsplit(m_err.group("target"))
                ecs["url"] = {
                    "original": m_err.group("target"),
                    "path": split.path,
                    "query": unquote_plus(split.query) if split.query else "",
                }
            if m_err.group("method"):
                ecs["http"] = {"request": {"method": m_err.group("method")}}
            return ecs

        return None

    @classmethod
    def normalize_event(cls, doc: dict[str, Any]) -> dict[str, Any]:
        """Normalize an Elasticsearch / Filebeat document into consistent ECS fields."""
        normalized: dict[str, Any] = dict(doc)
        raw_message = (
            _deep_get(normalized, "event.original")
            or _deep_get(normalized, "message")
            or ""
        )

        # If log fields are unparsed, attempt auth/web parsing on raw message
        parsed: dict[str, Any] | None = None
        if isinstance(raw_message, str) and raw_message:
            log_path = str(_deep_get(normalized, "log.file.path") or "").lower()
            if "auth" in log_path or "secure" in log_path:
                parsed = cls.parse_auth_line(raw_message) or cls.parse_web_line(raw_message)
            elif "nginx" in log_path or "apache" in log_path or "access" in log_path:
                parsed = cls.parse_web_line(raw_message) or cls.parse_auth_line(raw_message)
            else:
                # Auto-detect format when file path is absent
                if not _deep_get(normalized, "event.category"):
                    parsed = cls.parse_web_line(raw_message) or cls.parse_auth_line(raw_message)

        if parsed:
            for key in (
                "@timestamp",
                "event.kind",
                "event.category",
                "event.action",
                "event.outcome",
                "event.original",
                "source.ip",
                "source.port",
                "destination.ip",
                "destination.domain",
                "user.name",
                "http.request.method",
                "http.request.body.content",
                "http.response.status_code",
                "url.original",
                "url.path",
                "url.query",
                "user_agent.original",
                "process.name",
                "process.command_line",
                "host.name",
                "message",
            ):
                val = _deep_get(parsed, key)
                if val is not None and _deep_get(normalized, key) is None:
                    _deep_set(normalized, key, val)

        # Ensure URL query is URL-decoded for detection if present
        raw_query = _deep_get(normalized, "url.query")
        if isinstance(raw_query, str) and "%" in raw_query:
            _deep_set(normalized, "url.decoded_query", unquote_plus(raw_query))
            normalized.setdefault("url", {})
            if isinstance(normalized["url"], dict):
                normalized["url"]["query"] = unquote_plus(raw_query)

        # Map common legacy/Filebeat aliases to canonical ECS fields
        alias_map = {
            "client.ip": "source.ip",
            "src_ip": "source.ip",
            "source_ip": "source.ip",
            "server.ip": "destination.ip",
            "dest_ip": "destination.ip",
            "host.ip": "destination.ip",
        }
        for src_key, dst_key in alias_map.items():
            if _deep_get(normalized, dst_key) is None:
                val = _deep_get(normalized, src_key)
                if isinstance(val, list) and val:
                    val = val[0]
                if isinstance(val, str):
                    if ip := _safe_ip(val):
                        _deep_set(normalized, dst_key, ip)

        if not _deep_get(normalized, "@timestamp"):
            normalized["@timestamp"] = datetime.now(timezone.utc).isoformat()

        if not _deep_get(normalized, "event.original") and isinstance(raw_message, str):
            _deep_set(normalized, "event.original", raw_message)

        return normalized
