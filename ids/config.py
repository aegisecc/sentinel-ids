"""Configuration loader, validator, and environment variable override handler."""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_SEVERITIES = ("low", "medium", "high", "critical")
VALID_QUERY_FORMATS = ("lucene", "dsl", "esql")

SECRET_ENV_OVERRIDES: dict[tuple[str, ...], str] = {
    ("elasticsearch", "password"): "IDS_ES_PASSWORD",
    ("elasticsearch", "api_key"): "IDS_ES_API_KEY",
    ("alerting", "channels", "slack", "webhook_url"): "IDS_SLACK_WEBHOOK",
    ("alerting", "channels", "email", "username"): "IDS_SMTP_USERNAME",
    ("alerting", "channels", "email", "password"): "IDS_SMTP_PASSWORD",
    ("alerting", "channels", "pagerduty", "routing_key"): "IDS_PAGERDUTY_ROUTING_KEY",
    ("response", "actions", "webhook", "url"): "IDS_RESPONSE_WEBHOOK",
    ("response", "actions", "account_lockout", "api_url"): "IDS_LOCKOUT_API_URL",
}

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "api_key",
        "routing_key",
        "webhook_url",
        "token",
        "secret",
        "authorization",
    }
)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


def _set_nested(data: dict[str, Any], path: tuple[str, ...], value: str) -> None:
    cur: dict[str, Any] = data
    for key in path[:-1]:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[key] = nxt
        cur = nxt
    cur[path[-1]] = value


def _get_nested(data: dict[str, Any], path: tuple[str, ...], default: Any = None) -> Any:
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def redact_secrets(obj: Any) -> Any:
    """Return a deep copy of obj with sensitive fields masked."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS and v:
                out[k] = "***REDACTED***"
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets(item) for item in obj]
    return obj


@dataclass
class IDSConfig:
    """Typed wrapper around validated IDS configuration."""

    raw: dict[str, Any] = field(default_factory=dict)
    base_dir: Path = field(default_factory=Path.cwd)

    @property
    def elasticsearch(self) -> dict[str, Any]:
        return self.raw["elasticsearch"]

    @property
    def ingestion(self) -> dict[str, Any]:
        return self.raw["ingestion"]

    @property
    def detection(self) -> dict[str, Any]:
        return self.raw["detection"]

    @property
    def mitre(self) -> dict[str, Any]:
        return self.raw["mitre"]

    @property
    def alerting(self) -> dict[str, Any]:
        return self.raw["alerting"]

    @property
    def response(self) -> dict[str, Any]:
        return self.raw["response"]

    @property
    def reporting(self) -> dict[str, Any]:
        return self.raw["reporting"]

    @property
    def logging_cfg(self) -> dict[str, Any]:
        return self.raw.get("logging", {"level": "INFO", "format": "json"})

    def resolve_path(self, path_str: str) -> Path:
        """Resolve a path relative to the config directory if not absolute."""
        p = Path(path_str)
        if p.is_absolute():
            return p
        return (self.base_dir / p).resolve()

    def redacted_dict(self) -> dict[str, Any]:
        """Return a redacted representation safe for logging."""
        return redact_secrets(copy.deepcopy(self.raw))


def load_config(config_path: str | Path) -> IDSConfig:
    """Load YAML config safely, apply env var overrides, and validate."""
    cfg_path = Path(config_path).resolve()
    if not cfg_path.is_file():
        raise ConfigError(f"Configuration file not found: {cfg_path}")

    with cfg_path.open("r", encoding="utf-8") as fh:
        loaded = yaml.safe_load(fh)

    if not isinstance(loaded, dict):
        raise ConfigError("Configuration root must be a YAML mapping.")

    data: dict[str, Any] = copy.deepcopy(loaded)

    # Apply environment variable overrides for secrets and sensitive endpoints
    for nested_path, env_var in SECRET_ENV_OVERRIDES.items():
        env_val = os.environ.get(env_var)
        if env_val is not None and env_val != "":
            _set_nested(data, nested_path, env_val)

    # Optional general overrides
    if os.environ.get("IDS_ES_HOSTS"):
        hosts = [h.strip() for h in os.environ["IDS_ES_HOSTS"].split(",") if h.strip()]
        if hosts:
            _set_nested(data, ("elasticsearch", "hosts"), hosts)  # type: ignore[arg-type]

    if os.environ.get("IDS_ES_USERNAME"):
        _set_nested(data, ("elasticsearch", "username"), os.environ["IDS_ES_USERNAME"])

    _validate_config(data)
    return IDSConfig(raw=data, base_dir=cfg_path.parent)


def _validate_config(data: dict[str, Any]) -> None:
    required_sections = (
        "elasticsearch",
        "ingestion",
        "detection",
        "mitre",
        "alerting",
        "response",
        "reporting",
    )
    for sec in required_sections:
        if not isinstance(data.get(sec), dict):
            raise ConfigError(f"Missing or invalid config section: '{sec}'")

    es = data["elasticsearch"]
    hosts = es.get("hosts")
    if not isinstance(hosts, list) or not hosts:
        raise ConfigError("elasticsearch.hosts must be a non-empty list.")

    poll_interval = data["ingestion"].get("poll_interval_seconds", 30)
    if not isinstance(poll_interval, (int, float)) or poll_interval <= 0:
        raise ConfigError("ingestion.poll_interval_seconds must be > 0.")

    query_format = data["detection"].get("query_format", "lucene")
    if query_format not in VALID_QUERY_FORMATS:
        raise ConfigError(
            f"detection.query_format must be one of {VALID_QUERY_FORMATS}, got {query_format!r}"
        )

    bf = _get_nested(data, ("detection", "thresholds", "brute_force"), {})
    if bf:
        if bf.get("window_seconds", 60) <= 0 or bf.get("failure_count", 5) <= 0:
            raise ConfigError("Brute force threshold window_seconds and failure_count must be > 0.")

    policies = _get_nested(data, ("alerting", "severity_policies"), {})
    for sev in policies:
        if sev not in VALID_SEVERITIES:
            raise ConfigError(f"Invalid severity policy '{sev}'; expected {VALID_SEVERITIES}")
