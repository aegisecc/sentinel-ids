"""Automated response orchestrator with opt-in checks, safety guards, and audit trail."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

from ids.config import IDSConfig
from ids.response.ip_blocker import CommandRunner, IPBlocker, _default_runner
from ids.response.webhook_caller import WebhookCaller

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SAFE_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


class ResponseEngine:
    """Executes opt-in automated response actions with before/after audit logging."""

    def __init__(
        self,
        config: IDSConfig,
        command_runner: CommandRunner | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.resp_cfg = config.response
        self.actions_cfg = self.resp_cfg.get("actions", {})
        self.dry_run = bool(self.resp_cfg.get("dry_run", False))
        self._runner: CommandRunner = command_runner or _default_runner
        self._audit_path: Path = config.resolve_path(
            self.resp_cfg.get("audit_log_path", "./data/response_audit.jsonl")
        )
        self._allowed_scripts_dir: Path = config.resolve_path(
            self.resp_cfg.get("allowed_scripts_dir", "./scripts")
        )

        self.ip_blocker = IPBlocker(
            cfg=self.actions_cfg.get("ip_block", {}),
            protected_ips=self.resp_cfg.get("protected_ips", ["127.0.0.1", "::1"]),
            dry_run=self.dry_run,
            runner=self._runner,
        )
        self.webhook_caller = WebhookCaller(
            cfg=self.actions_cfg.get("webhook", {}),
            http_client=http_client,
        )
        self._locked_users: set[str] = set()

    def _action_permitted(
        self,
        action_name: str,
        severity: str,
        rule_key: str | None,
    ) -> bool:
        """Check strict opt-in settings globally, per-rule, and per-severity."""
        if not bool(self.resp_cfg.get("enabled", False)):
            return False

        rule_overrides = self.resp_cfg.get("rule_overrides", {}) or {}
        if rule_key and isinstance(rule_overrides.get(rule_key), dict):
            override = rule_overrides[rule_key]
            if override.get("enabled") is False:
                return False
            allowed_actions = override.get("actions")
            if isinstance(allowed_actions, list):
                return action_name in allowed_actions

        action_cfg = self.actions_cfg.get(action_name, {})
        if not bool(action_cfg.get("enabled", False)):
            return False

        min_sev = str(action_cfg.get("min_severity", "high")).lower()
        return _SEVERITY_RANK.get(severity.lower(), 0) >= _SEVERITY_RANK.get(min_sev, 3)

    def _write_audit(self, entry: dict[str, Any]) -> None:
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self._audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str, ensure_ascii=False) + "\n")
        logger.info("Recorded automated response audit entry", extra=entry)

    async def _lock_account(self, alert: dict[str, Any]) -> dict[str, Any]:
        cfg = self.actions_cfg.get("account_lockout", {})
        username = str(alert.get("user_name") or "").strip()
        if not _SAFE_USERNAME_RE.match(username):
            raise ValueError(f"Unsafe or missing username for lockout: {username!r}")

        protected_users = {str(u) for u in (self.resp_cfg.get("protected_users") or [])}
        if username in protected_users:
            raise ValueError(f"Refusing to lock protected user: {username!r}")

        before_state = {"username": username, "locked": username in self._locked_users}
        mode = str(cfg.get("mode", "command")).lower()

        if mode == "webhook":
            res = await self.webhook_caller.post_alert(
                alert,
                url_override=str(cfg.get("api_url") or ""),
                extra_payload={"action": "account_lockout", "target_username": username},
            )
            after_state: dict[str, Any] = {
                "username": username,
                "locked": True,
                "mode": "webhook",
                "result": res,
                "dry_run": self.dry_run,
            }
        else:
            template = cfg.get("command_template") or ["usermod", "-L", "{username}"]
            if not isinstance(template, list) or not template:
                raise ValueError("account_lockout.command_template must be a non-empty list.")
            cmd = [str(part).replace("{username}", username) for part in template]
            if not self.dry_run:
                rc, out, err = await self._runner(cmd)
                if rc != 0:
                    raise RuntimeError(f"Lockout command failed (rc={rc}): {err.strip() or out.strip()}")
            after_state = {
                "username": username,
                "locked": True,
                "mode": "command",
                "command": cmd,
                "dry_run": self.dry_run,
            }

        self._locked_users.add(username)
        return {"before": before_state, "after": after_state}

    async def _run_custom_script(self, alert: dict[str, Any]) -> dict[str, Any]:
        cfg = self.actions_cfg.get("custom_script", {})
        raw_script = str(cfg.get("script_path") or "").strip()
        if not raw_script:
            raise ValueError("custom_script.script_path is not configured.")

        script_path = self.config.resolve_path(raw_script)
        allowed_dir = self._allowed_scripts_dir.resolve()
        try:
            script_path.relative_to(allowed_dir)
        except ValueError as exc:
            raise ValueError(
                f"Custom script '{script_path}' must reside inside allowed_scripts_dir '{allowed_dir}'."
            ) from exc

        if not script_path.is_file():
            raise FileNotFoundError(f"Custom script not found: {script_path}")

        timeout = float(cfg.get("timeout_seconds", 30))
        safe_env = {
            "IDS_ALERT_ID": str(alert.get("alert_id", "")),
            "IDS_RULE_NAME": str(alert.get("rule_name", "")),
            "IDS_SEVERITY": str(alert.get("severity", "")),
            "IDS_SOURCE_IP": str(alert.get("source_ip", "")),
            "IDS_DESTINATION": str(alert.get("destination", "")),
            "IDS_TIMESTAMP": str(alert.get("timestamp", "")),
            "IDS_USER_NAME": str(alert.get("user_name") or ""),
        }
        before_state = {"script": str(script_path), "executed": False}

        if not self.dry_run:
            proc = await asyncio.create_subprocess_exec(
                str(script_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=safe_env,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            rc = proc.returncode or 0
            if rc != 0:
                raise RuntimeError(
                    f"Custom script failed (rc={rc}): {stderr_b.decode('utf-8', errors='replace')[:300]}"
                )
            after_state: dict[str, Any] = {
                "script": str(script_path),
                "executed": True,
                "return_code": rc,
                "stdout": stdout_b.decode("utf-8", errors="replace")[:300],
            }
        else:
            after_state = {"script": str(script_path), "executed": True, "dry_run": True}

        return {"before": before_state, "after": after_state}

    async def handle_alert(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        """Execute all permitted opt-in automated response actions for an alert."""
        severity = str(alert.get("severity", "medium")).lower()
        rule_key = alert.get("rule_key")
        records: list[dict[str, Any]] = []

        action_runners: list[tuple[str, Callable[[], Awaitable[dict[str, Any]]]]] = [
            ("ip_block", lambda: self.ip_blocker.block_ip(str(alert.get("source_ip", "")))),
            ("account_lockout", lambda: self._lock_account(alert)),
            ("webhook", lambda: self._run_webhook_with_state(alert)),
            ("custom_script", lambda: self._run_custom_script(alert)),
        ]

        for action_name, runner_fn in action_runners:
            if not self._action_permitted(action_name, severity, rule_key):
                continue

            ts = datetime.now(timezone.utc).isoformat()
            try:
                state = await runner_fn()
                record = {
                    "timestamp": ts,
                    "alert_id": alert.get("alert_id"),
                    "rule_key": rule_key,
                    "action": action_name,
                    "status": "success",
                    "before_state": state.get("before"),
                    "after_state": state.get("after"),
                }
            except Exception as exc:
                record = {
                    "timestamp": ts,
                    "alert_id": alert.get("alert_id"),
                    "rule_key": rule_key,
                    "action": action_name,
                    "status": "error",
                    "error": str(exc),
                }
            self._write_audit(record)
            records.append(record)

        return records

    async def _run_webhook_with_state(self, alert: dict[str, Any]) -> dict[str, Any]:
        before_state = {"webhook_dispatched": False}
        res = await self.webhook_caller.post_alert(alert)
        return {"before": before_state, "after": {"webhook_dispatched": True, **res}}
