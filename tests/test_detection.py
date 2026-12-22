"""Unit tests for ECS log parsing, Sigma detection engine, translation, and ES retry logic."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from elasticsearch.exceptions import ConnectionError as ESConnectionError

from ids.config import IDSConfig, load_config
from ids.detection.sigma_engine import SigmaEngine
from ids.ingestion.filebeat_reader import FilebeatReader
from ids.ingestion.log_parser import LogParser


def _make_config(tmp_path: Path) -> IDSConfig:
    repo_root = Path(__file__).resolve().parents[1]
    cfg = load_config(repo_root / "config.yaml")
    cfg.raw["ingestion"]["state_file"] = str(tmp_path / "state.json")
    cfg.raw["response"]["audit_log_path"] = str(tmp_path / "audit.jsonl")
    return cfg


def test_parse_auth_logs_ssh_sudo_pam() -> None:
    ssh_fail = (
        "Dec 15 08:10:01 srv1 sshd[2201]: Failed password for invalid user oracle "
        "from 198.51.100.44 port 55122 ssh2"
    )
    ecs = LogParser.parse_auth_line(ssh_fail)
    assert ecs is not None
    assert ecs["event"]["category"] == ["authentication"]
    assert ecs["event"]["outcome"] == "failure"
    assert ecs["source"]["ip"] == "198.51.100.44"
    assert ecs["user"]["name"] == "oracle"

    sudo_line = (
        "Dec 15 08:11:00 srv1 sudo[2300]: deploy : TTY=pts/0 ; PWD=/home/deploy ; "
        "USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
    )
    ecs_sudo = LogParser.parse_auth_line(sudo_line)
    assert ecs_sudo is not None
    assert ecs_sudo["event"]["action"] == "sudo_command"
    assert ecs_sudo["user"]["name"] == "deploy"
    assert ecs_sudo["user"]["target"]["name"] == "root"

    pam_line = (
        "Dec 15 08:12:00 srv1 sshd[2350]: pam_unix(sshd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.99 user=root"
    )
    ecs_pam = LogParser.parse_auth_line(pam_line)
    assert ecs_pam is not None
    assert ecs_pam["event"]["outcome"] == "failure"
    assert ecs_pam["source"]["ip"] == "203.0.113.99"


def test_parse_web_log_url_decoded_sqli() -> None:
    line = (
        '203.0.113.77 - - [15/Dec/2026:08:15:00 +0000] '
        '"GET /items?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" '
        '200 1024 "-" "sqlmap/1.8"'
    )
    ecs = LogParser.parse_web_line(line)
    assert ecs is not None
    assert ecs["event"]["category"] == ["web"]
    assert ecs["source"]["ip"] == "203.0.113.77"
    assert ecs["http"]["response"]["status_code"] == 200
    assert "UNION SELECT" in ecs["url"]["query"]
    assert ecs["user_agent"]["original"] == "sqlmap/1.8"


def test_sigma_rules_loaded_and_translated(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    engine = SigmaEngine(cfg)
    assert len(engine.rules) >= 2

    dsl_queries = engine.get_translated_queries("dsl")
    esql_queries = engine.get_translated_queries("esql")
    lucene_queries = engine.get_translated_queries("lucene")

    assert all(isinstance(q["query"], dict) and "query" in q["query"] for q in dsl_queries)
    assert all(isinstance(q["query"], str) and "| where" in q["query"] for q in esql_queries)
    assert all(isinstance(q["query"], str) and len(q["query"]) > 0 for q in lucene_queries)


def test_brute_force_windowed_detection_and_mitre(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.raw["detection"]["thresholds"]["brute_force"] = {
        "window_seconds": 60,
        "failure_count": 5,
    }
    engine = SigmaEngine(cfg)

    base_ts = datetime(2026, 12, 15, 8, 0, 0, tzinfo=timezone.utc)
    alerts_total: list[dict[str, Any]] = []

    # 4 failures should not trigger alert
    for i in range(4):
        ev = LogParser.normalize_event(
            {
                "@timestamp": (base_ts + timedelta(seconds=i * 5)).isoformat(),
                "message": f"Dec 15 08:00:0{i} web01 sshd[101]: Failed password for root from 198.51.100.10 port 4444 ssh2",
                "log": {"file": {"path": "/var/log/auth.log"}},
            }
        )
        alerts_total.extend(engine.evaluate_event(ev))
    assert alerts_total == []

    # 5th failure within 60s triggers alert; 6th within cooldown is deduplicated
    for i in (4, 5):
        ev = LogParser.normalize_event(
            {
                "@timestamp": (base_ts + timedelta(seconds=i * 5)).isoformat(),
                "message": f"Dec 15 08:00:1{i} web01 sshd[101]: Failed password for root from 198.51.100.10 port 4444 ssh2",
                "log": {"file": {"path": "/var/log/auth.log"}},
            }
        )
        alerts_total.extend(engine.evaluate_event(ev))

    assert len(alerts_total) == 1
    alert = alerts_total[0]
    for required_field in (
        "alert_id",
        "timestamp",
        "source_ip",
        "destination",
        "rule_name",
        "severity",
        "raw_log_excerpt",
        "mitre_attack",
    ):
        assert required_field in alert and alert[required_field]

    assert alert["source_ip"] == "198.51.100.10"
    assert alert["severity"] == "high"
    tech_ids = {m["technique_id"] for m in alert["mitre_attack"]}
    assert {"T1110", "T1110.001", "T1110.003"}.issubset(tech_ids)
    assert all(m["url"].startswith("https://attack.mitre.org/") for m in alert["mitre_attack"])


def test_sql_injection_detection_query_and_post_body(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    engine = SigmaEngine(cfg)

    web_ev = LogParser.normalize_event(
        {
            "message": (
                '203.0.113.88 - - [15/Dec/2026:08:20:00 +0000] '
                '"GET /login?user=admin%27%20OR%201%3D1--%20 HTTP/1.1" 200 321 "-" "Mozilla/5.0"'
            ),
            "log": {"file": {"path": "/var/log/nginx/access.log"}},
        }
    )
    alerts = engine.evaluate_event(web_ev)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["mitre_attack"][0]["technique_id"] == "T1190"

    post_ev = LogParser.normalize_event(
        {
            "@timestamp": "2026-12-15T08:25:00+00:00",
            "event": {"category": ["web"], "original": "POST /api/login body=username=a'; DROP TABLE users;--"},
            "source": {"ip": "198.51.100.99"},
            "http": {"request": {"method": "POST", "body": {"content": "username=a'; DROP TABLE users;"}}},
        }
    )
    post_alerts = engine.evaluate_event(post_ev)
    assert len(post_alerts) == 1
    assert post_alerts[0]["source_ip"] == "198.51.100.99"


@pytest.mark.asyncio
async def test_filebeat_reader_retry_backoff_and_dedup(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.raw["elasticsearch"]["max_retries"] = 2
    cfg.raw["elasticsearch"]["retry_base_delay"] = 0.01

    mock_client = AsyncMock()
    mock_client.search.side_effect = [
        ESConnectionError("temporary outage"),
        {
            "hits": {
                "hits": [
                    {
                        "_id": "doc-1",
                        "_index": "filebeat-2026.12.15",
                        "_source": {
                            "@timestamp": "2026-12-15T08:30:00+00:00",
                            "message": '203.0.113.10 - - [15/Dec/2026:08:30:00 +0000] "GET /?q=UNION+SELECT+1 HTTP/1.1" 200 10 "-" "curl"',
                        },
                    }
                ]
            }
        },
        {
            "hits": {
                "hits": [
                    {
                        "_id": "doc-1",
                        "_index": "filebeat-2026.12.15",
                        "_source": {
                            "@timestamp": "2026-12-15T08:30:00+00:00",
                            "message": "duplicate doc should be skipped",
                        },
                    }
                ]
            }
        },
    ]

    reader = FilebeatReader(cfg, client=mock_client)
    first_batch = await reader.fetch_recent_logs()
    assert len(first_batch) == 1
    assert first_batch[0]["source"]["ip"] == "203.0.113.10"

    second_batch = await reader.fetch_recent_logs()
    assert second_batch == []
