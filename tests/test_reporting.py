"""Unit tests for PDF, HTML, CSV, JSON reporting and injection hardening."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ids.config import IDSConfig, load_config
from ids.reporting.report_generator import ReportGenerator


def _make_config(tmp_path: Path) -> IDSConfig:
    repo_root = Path(__file__).resolve().parents[1]
    cfg = load_config(repo_root / "config.yaml")
    cfg.raw["reporting"]["output_dir"] = str(tmp_path / "reports")
    return cfg


def _sample_alerts() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    return [
        {
            "alert_id": "a1",
            "timestamp": (now - timedelta(hours=2)).isoformat(),
            "severity": "critical",
            "rule_id": "sql-1",
            "rule_name": "Web SQL Injection Attempt",
            "source_ip": "203.0.113.50",
            "destination": "/login",
            "url_path": "/login",
            "mitre_attack": [
                {
                    "technique_id": "T1190",
                    "technique_name": "Exploit Public-Facing Application",
                    "tactic": "Initial Access",
                    "url": "https://attack.mitre.org/techniques/T1190/",
                }
            ],
            "raw_log_excerpt": 'GET /login?q=<script>alert("xss")</script> UNION SELECT 1',
        },
        {
            "alert_id": "a2",
            "timestamp": (now - timedelta(hours=1)).isoformat(),
            "severity": "high",
            "rule_id": "bf-1",
            "rule_name": "=CMD|' /C calc'!A0",
            "source_ip": "198.51.100.22",
            "destination": "srv1",
            "mitre_attack": [
                {
                    "technique_id": "T1110",
                    "technique_name": "Brute Force",
                    "tactic": "Credential Access",
                    "url": "https://attack.mitre.org/techniques/T1110/",
                }
            ],
            "raw_log_excerpt": "+1+1=2 Failed password for admin",
        },
    ]


def test_generate_all_report_formats_and_content(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    generator = ReportGenerator(cfg)
    alerts = _sample_alerts()

    outputs = generator.generate(
        alerts=alerts,
        formats=["html", "pdf", "csv", "json"],
        title="Custom IDS Audit",
        included_sections=["summary", "timeline", "top_offenders", "mitre_heatmap", "alerts_table"],
    )

    assert set(outputs.keys()) == {"html", "pdf", "csv", "json"}
    for path in outputs.values():
        assert path.is_file()
        assert path.stat().st_size > 0

    # Verify PDF magic header
    assert outputs["pdf"].read_bytes()[:4] == b"%PDF"

    # Verify JSON structure & summaries
    json_data = json.loads(outputs["json"].read_text(encoding="utf-8"))
    assert json_data["metadata"]["title"] == "Custom IDS Audit"
    assert json_data["summary"]["total_alerts"] == 2
    assert json_data["summary"]["by_severity"]["critical"] == 1
    assert json_data["summary"]["by_severity"]["high"] == 1
    assert len(json_data["summary"]["mitre_heatmap"]) == 2

    # Verify HTML XSS escaping (no raw <script>alert("xss")</script>)
    html_text = outputs["html"].read_text(encoding="utf-8")
    assert "Custom IDS Audit" in html_text
    assert '<script>alert("xss")</script>' not in html_text
    assert "T1190" in html_text
    assert "T1110" in html_text

    # Verify CSV formula injection neutralization
    with outputs["csv"].open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert rows[1]["rule_name"].startswith("'=")
    assert rows[1]["raw_log_excerpt"].startswith("'+")


def test_report_date_range_filtering(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    generator = ReportGenerator(cfg)
    now = datetime.now(timezone.utc)

    old_alert = _sample_alerts()[0]
    old_alert["timestamp"] = (now - timedelta(days=30)).isoformat()
    recent_alert = _sample_alerts()[1]

    outputs = generator.generate(
        alerts=[old_alert, recent_alert],
        formats=["json"],
        start_dt=now - timedelta(days=2),
        end_dt=now,
    )
    data = json.loads(outputs["json"].read_text(encoding="utf-8"))
    assert data["summary"]["total_alerts"] == 1
    assert data["alerts"][0]["alert_id"] == "a2"
