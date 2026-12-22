"""Unit tests for alert routing, notification channels, secret redaction, and response hardening."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from ids.alerting.alert_manager import AlertManager
from ids.alerting.pagerduty_notifier import PagerDutyNotifier
from ids.alerting.slack_notifier import SlackNotifier
from ids.alerting.syslog_notifier import SyslogNotifier
from ids.config import IDSConfig, load_config
from ids.response.ip_blocker import IPBlocker
from ids.response.response_engine import ResponseEngine
from ids.response.webhook_caller import WebhookCaller


def _make_config(tmp_path: Path) -> IDSConfig:
    repo_root = Path(__file__).resolve().parents[1]
    cfg = load_config(repo_root / "config.yaml")
    cfg.raw["ingestion"]["state_file"] = str(tmp_path / "state.json")
    cfg.raw["response"]["audit_log_path"] = str(tmp_path / "audit.jsonl")
    cfg.raw["response"]["allowed_scripts_dir"] = str(tmp_path / "scripts")
    return cfg


def _sample_alert(severity: str, source_ip: str = "203.0.113.55", user_name: str | None = "attacker") -> dict[str, Any]:
    return {
        "alert_id": "alert-1234",
        "timestamp": "2026-12-15T08:30:00+00:00",
        "source_ip": source_ip,
        "destination": "web01",
        "rule_id": "f4c8b1d0-7e9a-4f3c-9b2d-1a2b3c4d5e01",
        "rule_key": "ssh-http-brute-force",
        "rule_name": "Authentication Brute Force Attempt",
        "severity": severity,
        "raw_log_excerpt": "Failed password for attacker\nFAKE SYSLOG LINE",
        "mitre_attack": [
            {
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "tactic": "Credential Access",
                "url": "https://attack.mitre.org/techniques/T1110/",
            }
        ],
        "user_name": user_name,
    }


def test_env_var_secret_override_and_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    monkeypatch.setenv("IDS_ES_PASSWORD", "super-secret-es-pw")
    monkeypatch.setenv("IDS_SLACK_WEBHOOK", "https://hooks.slack.com/services/T000/B000/SECRET")

    cfg = load_config(repo_root / "config.yaml")
    assert cfg.elasticsearch["password"] == "super-secret-es-pw"
    assert cfg.alerting["channels"]["slack"]["webhook_url"].endswith("/SECRET")

    redacted = cfg.redacted_dict()
    assert redacted["elasticsearch"]["password"] == "***REDACTED***"
    assert redacted["alerting"]["channels"]["slack"]["webhook_url"] == "***REDACTED***"


@pytest.mark.asyncio
async def test_alert_routing_by_severity(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    for ch in ("elasticsearch", "syslog", "slack", "email", "pagerduty"):
        cfg.raw["alerting"]["channels"][ch]["enabled"] = True

    es_writer = AsyncMock()
    notifiers = {
        "syslog": AsyncMock(send=AsyncMock(return_value=True)),
        "slack": AsyncMock(send=AsyncMock(return_value=True)),
        "email": AsyncMock(send=AsyncMock(return_value=True)),
        "pagerduty": AsyncMock(send=AsyncMock(return_value=True)),
    }
    resp_engine = AsyncMock(handle_alert=AsyncMock(return_value=[{"action": "ip_block", "status": "success"}]))

    manager = AlertManager(cfg, es_writer=es_writer, response_engine=resp_engine, notifiers=notifiers)

    low_res = await manager.dispatch(_sample_alert("low"))
    assert set(low_res["channels"]) == {"elasticsearch", "syslog"}
    assert notifiers["slack"].send.await_count == 0
    assert resp_engine.handle_alert.await_count == 0

    med_res = await manager.dispatch(_sample_alert("medium"))
    assert set(med_res["channels"]) == {"elasticsearch", "syslog", "slack", "email"}
    assert notifiers["pagerduty"].send.await_count == 0
    assert resp_engine.handle_alert.await_count == 0

    high_res = await manager.dispatch(_sample_alert("high"))
    assert set(high_res["channels"]) == {"elasticsearch", "syslog", "slack", "email"}
    assert resp_engine.handle_alert.await_count == 1

    crit_res = await manager.dispatch(_sample_alert("critical"))
    assert set(crit_res["channels"]) == {"elasticsearch", "syslog", "slack", "email", "pagerduty"}
    assert resp_engine.handle_alert.await_count == 2


def test_syslog_crlf_sanitization() -> None:
    notifier = SyslogNotifier({"mode": "udp"})
    formatted = notifier.format_message(_sample_alert("high"))
    assert "\n" not in formatted
    assert "\r" not in formatted


@pytest.mark.asyncio
async def test_slack_and_pagerduty_payloads() -> None:
    requests_seen: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"status": "ok"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        slack = SlackNotifier({"webhook_url": "https://hooks.slack.com/services/A/B/C"}, http_client=client)
        await slack.send(_sample_alert("medium"))

        pd = PagerDutyNotifier({"routing_key": "rk-test-123"}, http_client=client)
        await pd.send(_sample_alert("critical"))

    assert len(requests_seen) == 2
    assert "attachments" in requests_seen[0][1]
    assert requests_seen[1][1]["routing_key"] == "rk-test-123"
    assert requests_seen[1][1]["payload"]["severity"] == "critical"


@pytest.mark.asyncio
async def test_response_opt_in_and_security_guards(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    commands_run: list[list[str]] = []

    async def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        commands_run.append(cmd)
        return 0, "ok", ""

    # Master switch disabled by default -> zero actions taken
    engine_disabled = ResponseEngine(cfg, command_runner=fake_runner)
    assert await engine_disabled.handle_alert(_sample_alert("critical")) == []
    assert commands_run == []

    # Enable response + ip_block + account_lockout
    cfg.raw["response"]["enabled"] = True
    cfg.raw["response"]["actions"]["ip_block"]["enabled"] = True
    cfg.raw["response"]["actions"]["ip_block"]["backend"] = "iptables"
    cfg.raw["response"]["actions"]["ip_block"]["ttl_seconds"] = 0
    cfg.raw["response"]["actions"]["account_lockout"]["enabled"] = True

    engine = ResponseEngine(cfg, command_runner=fake_runner)
    records = await engine.handle_alert(_sample_alert("high", source_ip="198.51.100.77", user_name="baduser"))
    assert len(records) == 2
    assert all(r["status"] == "success" for r in records)
    assert ["iptables", "-A", "INPUT", "-s", "198.51.100.77", "-j", "DROP"] in commands_run
    assert ["usermod", "-L", "baduser"] in commands_run

    # Protected IP (127.0.0.1) and malicious IP string rejected
    blocker = IPBlocker({"backend": "ufw"}, protected_ips=["127.0.0.1", "10.0.0.0/8"], runner=fake_runner)
    with pytest.raises(ValueError):
        await blocker.block_ip("127.0.0.1")
    with pytest.raises(ValueError):
        await blocker.block_ip("10.1.2.3")
    with pytest.raises(ValueError):
        await blocker.block_ip("1.2.3.4; rm -rf /")

    # Protected user and unsafe username rejected
    bad_records = await engine.handle_alert(_sample_alert("high", source_ip="198.51.100.78", user_name="root;id"))
    lock_rec = [r for r in bad_records if r["action"] == "account_lockout"][0]
    assert lock_rec["status"] == "error"

    # Script traversal outside allowed_scripts_dir rejected
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    outside_script = tmp_path / "evil.sh"
    outside_script.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
    cfg.raw["response"]["actions"]["custom_script"]["enabled"] = True
    cfg.raw["response"]["actions"]["custom_script"]["script_path"] = str(outside_script)
    engine_script = ResponseEngine(cfg, command_runner=fake_runner)
    script_recs = await engine_script.handle_alert(_sample_alert("high"))
    script_rec = [r for r in script_recs if r["action"] == "custom_script"][0]
    assert script_rec["status"] == "error"
    assert "allowed_scripts_dir" in script_rec["error"]

    # Webhook blocks insecure HTTP by default & metadata IP
    with pytest.raises(ValueError):
        WebhookCaller.validate_url("http://example.com/hook", allow_http=False)
    with pytest.raises(ValueError):
        WebhookCaller.validate_url("https://169.254.169.254/latest/meta-data", allow_http=False)
