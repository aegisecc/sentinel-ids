"""Report orchestrator for HTML, PDF, CSV, JSON formats and scheduled execution."""

from __future__ import annotations

import csv
import json
import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ids.config import IDSConfig
from ids.reporting.html_report import HTMLReportWriter
from ids.reporting.pdf_report import PDFReportWriter

logger = logging.getLogger(__name__)

_SAFE_PREFIX_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


def _neutralize_csv_cell(value: Any) -> str:
    """Prevent CSV spreadsheet formula injection (CWE-1236)."""
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def summarize_alerts(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute severity, rule, source IP, target, timeline, and MITRE heatmap summaries."""
    by_severity: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    by_source_ip: Counter[str] = Counter()
    by_target: Counter[str] = Counter()
    timeline: Counter[str] = Counter()
    mitre_counts: dict[str, dict[str, Any]] = {}

    for alert in alerts:
        sev = str(alert.get("severity", "medium")).lower()
        rule = str(alert.get("rule_name", "Unknown"))
        src = str(alert.get("source_ip", "unknown"))
        dst = str(alert.get("url_path") or alert.get("destination") or "unknown")
        ts = str(alert.get("timestamp", ""))[:13]  # Hourly bucket YYYY-MM-DDTHH
        bucket = f"{ts}:00Z" if ts else "unknown"

        by_severity[sev] += 1
        by_rule[rule] += 1
        by_source_ip[src] += 1
        by_target[dst] += 1
        timeline[bucket] += 1

        for m in alert.get("mitre_attack") or []:
            tid = str(m.get("technique_id", ""))
            if not tid:
                continue
            if tid not in mitre_counts:
                mitre_counts[tid] = {
                    "technique_id": tid,
                    "technique_name": m.get("technique_name", tid),
                    "tactic": m.get("tactic", "Unknown"),
                    "url": m.get("url", ""),
                    "count": 0,
                }
            mitre_counts[tid]["count"] += 1

    heatmap = sorted(mitre_counts.values(), key=lambda x: x["count"], reverse=True)
    return {
        "total_alerts": len(alerts),
        "by_severity": dict(by_severity),
        "by_rule": dict(by_rule.most_common(20)),
        "top_source_ips": by_source_ip.most_common(10),
        "top_targets": by_target.most_common(10),
        "timeline": dict(sorted(timeline.items())),
        "mitre_heatmap": heatmap,
    }


class ReportGenerator:
    """Orchestrates generation of PDF, HTML, CSV, and JSON security reports."""

    def __init__(self, config: IDSConfig) -> None:
        self.config = config
        self.rep_cfg = config.reporting
        self.html_writer = HTMLReportWriter()
        self.pdf_writer = PDFReportWriter()

    def generate(
        self,
        alerts: list[dict[str, Any]],
        formats: list[str] | None = None,
        start_dt: datetime | None = None,
        end_dt: datetime | None = None,
        title: str | None = None,
        output_dir: str | Path | None = None,
        logo_path: str | Path | None = None,
        included_sections: list[str] | None = None,
        filename_prefix: str = "ids_report",
    ) -> dict[str, Path]:
        """Generate reports in the requested formats and return output file paths."""
        now = datetime.now(timezone.utc)
        end_dt = (end_dt or now).astimezone(timezone.utc)
        default_days = int(self.rep_cfg.get("default_days", 7))
        start_dt = (start_dt or (end_dt - timedelta(days=default_days))).astimezone(timezone.utc)

        filtered = self._filter_by_date(alerts, start_dt, end_dt)
        summary = summarize_alerts(filtered)

        out_dir = (
            Path(output_dir).resolve()
            if output_dir
            else self.config.resolve_path(self.rep_cfg.get("output_dir", "./reports"))
        )
        out_dir.mkdir(parents=True, exist_ok=True)

        safe_prefix = _SAFE_PREFIX_RE.sub("_", filename_prefix).strip("._") or "ids_report"
        stamp = now.strftime("%Y%m%d_%H%M%S")

        rep_title = title or str(self.rep_cfg.get("title", "Log-Based IDS Security Report"))
        sections = included_sections or list(
            self.rep_cfg.get(
                "included_sections",
                ["summary", "timeline", "top_offenders", "mitre_heatmap", "alerts_table"],
            )
        )
        resolved_logo: Path | None = None
        raw_logo = logo_path if logo_path is not None else self.rep_cfg.get("logo_path")
        if raw_logo:
            resolved_logo = self.config.resolve_path(str(raw_logo))

        chosen_formats = [
            f.lower()
            for f in (
                formats
                or self.rep_cfg.get("schedule", {}).get("formats")
                or ["html", "pdf", "csv", "json"]
            )
        ]

        start_str = start_dt.strftime("%Y-%m-%d %H:%M UTC")
        end_str = end_dt.strftime("%Y-%m-%d %H:%M UTC")
        gen_str = now.strftime("%Y-%m-%d %H:%M:%S UTC")

        outputs: dict[str, Path] = {}
        for fmt in chosen_formats:
            out_path = (out_dir / f"{safe_prefix}_{stamp}.{fmt}").resolve()
            out_path.relative_to(out_dir)  # Path containment guard

            if fmt == "html":
                self.html_writer.write(
                    output_path=out_path,
                    alerts=filtered,
                    summary=summary,
                    title=rep_title,
                    start_date=start_str,
                    end_date=end_str,
                    generated_at=gen_str,
                    included_sections=sections,
                    logo_path=resolved_logo,
                )
            elif fmt == "pdf":
                self.pdf_writer.write(
                    output_path=out_path,
                    alerts=filtered,
                    summary=summary,
                    title=rep_title,
                    start_date=start_str,
                    end_date=end_str,
                    generated_at=gen_str,
                    included_sections=sections,
                    logo_path=resolved_logo,
                )
            elif fmt == "csv":
                self._write_csv(out_path, filtered)
            elif fmt == "json":
                self._write_json(out_path, filtered, summary, rep_title, start_str, end_str, gen_str)
            else:
                raise ValueError(f"Unsupported report format: {fmt!r}")

            outputs[fmt] = out_path
            logger.info("Generated IDS report", extra={"format": fmt, "path": str(out_path)})

        return outputs

    @staticmethod
    def _filter_by_date(
        alerts: list[dict[str, Any]],
        start_dt: datetime,
        end_dt: datetime,
    ) -> list[dict[str, Any]]:
        kept: list[dict[str, Any]] = []
        for a in alerts:
            raw_ts = a.get("timestamp")
            if not isinstance(raw_ts, str) or not raw_ts:
                kept.append(a)
                continue
            try:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if start_dt <= dt <= end_dt:
                    kept.append(a)
            except ValueError:
                kept.append(a)
        return kept

    @staticmethod
    def _write_csv(output_path: Path, alerts: list[dict[str, Any]]) -> None:
        fieldnames = [
            "alert_id",
            "timestamp",
            "severity",
            "rule_id",
            "rule_name",
            "source_ip",
            "destination",
            "mitre_techniques",
            "raw_log_excerpt",
        ]
        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for a in alerts:
                mitre_str = "; ".join(
                    f"{m.get('technique_id')} ({m.get('technique_name')})"
                    for m in (a.get("mitre_attack") or [])
                )
                writer.writerow(
                    {
                        "alert_id": _neutralize_csv_cell(a.get("alert_id")),
                        "timestamp": _neutralize_csv_cell(a.get("timestamp")),
                        "severity": _neutralize_csv_cell(a.get("severity")),
                        "rule_id": _neutralize_csv_cell(a.get("rule_id")),
                        "rule_name": _neutralize_csv_cell(a.get("rule_name")),
                        "source_ip": _neutralize_csv_cell(a.get("source_ip")),
                        "destination": _neutralize_csv_cell(a.get("destination")),
                        "mitre_techniques": _neutralize_csv_cell(mitre_str),
                        "raw_log_excerpt": _neutralize_csv_cell(a.get("raw_log_excerpt")),
                    }
                )

    @staticmethod
    def _write_json(
        output_path: Path,
        alerts: list[dict[str, Any]],
        summary: dict[str, Any],
        title: str,
        start_date: str,
        end_date: str,
        generated_at: str,
    ) -> None:
        payload = {
            "metadata": {
                "title": title,
                "start_date": start_date,
                "end_date": end_date,
                "generated_at": generated_at,
            },
            "summary": summary,
            "alerts": alerts,
        }
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
