"""Severity-based alert routing across Elasticsearch, Syslog, Slack, Email, PagerDuty, and Response."""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable

from ids.alerting.email_notifier import EmailNotifier
from ids.alerting.pagerduty_notifier import PagerDutyNotifier
from ids.alerting.slack_notifier import SlackNotifier
from ids.alerting.syslog_notifier import SyslogNotifier
from ids.config import IDSConfig
from ids.response.response_engine import ResponseEngine

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_DEFAULT_POLICIES: dict[str, dict[str, Any]] = {
    "low": {"channels": ["elasticsearch", "syslog"], "trigger_response": False},
    "medium": {"channels": ["elasticsearch", "syslog", "slack", "email"], "trigger_response": False},
    "high": {"channels": ["elasticsearch", "syslog", "slack", "email"], "trigger_response": True},
    "critical": {
        "channels": ["elasticsearch", "syslog", "slack", "email", "pagerduty"],
        "trigger_response": True,
    },
}


class AlertManager:
    """Routes alerts to configured notification channels and response engine."""

    def __init__(
        self,
        config: IDSConfig,
        es_writer: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
        response_engine: ResponseEngine | None = None,
        notifiers: dict[str, Any] | None = None,
    ) -> None:
        self.config = config
        self.alert_cfg = config.alerting
        self.channels_cfg = self.alert_cfg.get("channels", {})
        self.policies = self.alert_cfg.get("severity_policies") or _DEFAULT_POLICIES
        self.es_writer = es_writer
        self.response_engine = response_engine or ResponseEngine(config)

        if notifiers is not None:
            self.notifiers = notifiers
        else:
            self.notifiers = {
                "email": EmailNotifier(self.channels_cfg.get("email", {})),
                "slack": SlackNotifier(self.channels_cfg.get("slack", {})),
                "pagerduty": PagerDutyNotifier(self.channels_cfg.get("pagerduty", {})),
                "syslog": SyslogNotifier(self.channels_cfg.get("syslog", {})),
            }

    def _channel_enabled_for_severity(self, channel: str, severity: str) -> bool:
        ch_cfg = self.channels_cfg.get(channel, {})
        if not bool(ch_cfg.get("enabled", False)):
            return False
        min_sev = str(ch_cfg.get("min_severity", "low")).lower()
        return _SEVERITY_RANK.get(severity.lower(), 1) >= _SEVERITY_RANK.get(min_sev, 1)

    async def dispatch(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Route a single alert according to severity policy and channel settings."""
        severity = str(alert.get("severity", "medium")).lower()
        policy = self.policies.get(severity, _DEFAULT_POLICIES["medium"])
        allowed_channels = list(policy.get("channels", []))

        logger.warning(
            "IDS alert triggered",
            extra={
                "alert_id": alert.get("alert_id"),
                "rule_name": alert.get("rule_name"),
                "severity": severity,
                "source_ip": alert.get("source_ip"),
                "destination": alert.get("destination"),
            },
        )

        dispatched_channels: list[str] = []
        errors: dict[str, str] = {}

        for channel in allowed_channels:
            if not self._channel_enabled_for_severity(channel, severity):
                continue

            try:
                if channel == "elasticsearch":
                    if self.es_writer is not None:
                        await self.es_writer(alert)
                        dispatched_channels.append("elasticsearch")
                elif channel in self.notifiers:
                    sent = await self.notifiers[channel].send(alert)
                    if sent:
                        dispatched_channels.append(channel)
            except Exception as exc:
                errors[channel] = str(exc)
                logger.error(
                    "Alert channel dispatch failed",
                    extra={"channel": channel, "alert_id": alert.get("alert_id"), "error": str(exc)},
                )

        response_records: list[dict[str, Any]] = []
        rule_overrides = self.config.response.get("rule_overrides", {}) or {}
        rule_opt_in = bool(
            alert.get("rule_key")
            and isinstance(rule_overrides.get(alert["rule_key"]), dict)
            and rule_overrides[alert["rule_key"]].get("enabled")
        )
        if policy.get("trigger_response") or rule_opt_in:
            response_records = await self.response_engine.handle_alert(alert)

        return {
            "alert_id": alert.get("alert_id"),
            "severity": severity,
            "channels": dispatched_channels,
            "errors": errors,
            "responses": response_records,
        }

    async def dispatch_all(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Dispatch a batch of alerts."""
        results: list[dict[str, Any]] = []
        for alert in alerts:
            results.append(await self.dispatch(alert))
        return results
