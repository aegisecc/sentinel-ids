"""IDS entry point, real-time asyncio orchestration loop, scheduled reporting, and CLI."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from ids.alerting.alert_manager import AlertManager
from ids.config import IDSConfig, load_config
from ids.detection.sigma_engine import SigmaEngine
from ids.ingestion.filebeat_reader import FilebeatReader
from ids.ingestion.log_parser import LogParser
from ids.logging_setup import setup_logging
from ids.reporting.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class IDSOrchestrator:
    """Coordinates real-time polling, Sigma evaluation, alert routing, and scheduled reports."""

    def __init__(self, config: IDSConfig) -> None:
        self.config = config
        self.reader = FilebeatReader(config)
        self.engine = SigmaEngine(config)
        self.alert_manager = AlertManager(config, es_writer=self.reader.index_alert)
        self.report_generator = ReportGenerator(config)
        self._stop_event = asyncio.Event()
        self._scheduler: AsyncIOScheduler | None = None

    async def run_cycle(self) -> int:
        """Execute a single poll -> evaluate -> alert/respond cycle."""
        events = await self.reader.fetch_recent_logs()
        if not events:
            return 0

        alerts = self.engine.evaluate_batch(events)
        if alerts:
            await self.alert_manager.dispatch_all(alerts)
        logger.info(
            "Completed IDS detection cycle",
            extra={"events_processed": len(events), "alerts_generated": len(alerts)},
        )
        return len(alerts)

    def _start_report_scheduler(self) -> None:
        sched_cfg = self.config.reporting.get("schedule", {})
        if not bool(sched_cfg.get("enabled", False)):
            return

        freq = str(sched_cfg.get("frequency", "daily")).lower()
        cron_expr = sched_cfg.get("cron")
        if cron_expr:
            trigger = CronTrigger.from_crontab(str(cron_expr), timezone=timezone.utc)
        elif freq == "weekly":
            trigger = CronTrigger(day_of_week="mon", hour=6, minute=0, timezone=timezone.utc)
        elif freq == "monthly":
            trigger = CronTrigger(day=1, hour=6, minute=0, timezone=timezone.utc)
        else:
            trigger = CronTrigger(hour=6, minute=0, timezone=timezone.utc)

        async def _scheduled_job() -> None:
            end_dt = datetime.now(timezone.utc)
            days = {"daily": 1, "weekly": 7, "monthly": 30}.get(freq, 7)
            start_dt = end_dt - timedelta(days=days)
            try:
                alerts = await self.reader.fetch_alerts(start_dt, end_dt)
                self.report_generator.generate(alerts, start_dt=start_dt, end_dt=end_dt)
            except Exception as exc:
                logger.error("Scheduled report generation failed", extra={"error": str(exc)})

        self._scheduler = AsyncIOScheduler(timezone=timezone.utc)
        self._scheduler.add_job(_scheduled_job, trigger=trigger, id="ids_scheduled_report")
        self._scheduler.start()
        logger.info("Started scheduled reporting", extra={"frequency": freq})

    async def run_forever(self, once: bool = False) -> None:
        """Run the async real-time detection loop until stopped."""
        poll_interval = float(self.config.ingestion.get("poll_interval_seconds", 30))
        if not once:
            self._start_report_scheduler()

        logger.info(
            "Starting Log-Based IDS",
            extra={
                "poll_interval_seconds": poll_interval,
                "rules_loaded": len(self.engine.rules),
                "config": self.config.redacted_dict(),
            },
        )

        try:
            while not self._stop_event.is_set():
                try:
                    await self.run_cycle()
                except Exception as exc:
                    logger.error("Error in IDS detection cycle", extra={"error": str(exc)})

                if once:
                    break

                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=poll_interval)
                except asyncio.TimeoutError:
                    continue
        finally:
            if self._scheduler is not None:
                self._scheduler.shutdown(wait=False)
            await self.reader.close()
            logger.info("Log-Based IDS stopped cleanly")

    def request_stop(self) -> None:
        self._stop_event.set()


def _parse_iso_date(val: str) -> datetime:
    dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def _cmd_report(config: IDSConfig, args: argparse.Namespace) -> int:
    end_dt = _parse_iso_date(args.end) if args.end else datetime.now(timezone.utc)
    if args.start:
        start_dt = _parse_iso_date(args.start)
    else:
        days = int(args.days or config.reporting.get("default_days", 7))
        start_dt = end_dt - timedelta(days=days)

    if args.input_json:
        raw = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        alerts = raw["alerts"] if isinstance(raw, dict) and "alerts" in raw else raw
    else:
        reader = FilebeatReader(config)
        try:
            alerts = await reader.fetch_alerts(start_dt, end_dt)
        finally:
            await reader.close()

    generator = ReportGenerator(config)
    outputs = generator.generate(
        alerts=alerts,
        formats=args.formats,
        start_dt=start_dt,
        end_dt=end_dt,
        title=args.title,
        output_dir=args.output_dir,
        logo_path=args.logo,
    )
    print(json.dumps({k: str(v) for k, v in outputs.items()}, indent=2))
    return 0


def _cmd_rules(config: IDSConfig, args: argparse.Namespace) -> int:
    engine = SigmaEngine(config)
    fmt = args.format or config.detection.get("query_format", "lucene")
    print(json.dumps(engine.get_translated_queries(fmt), indent=2, default=str))
    return 0


def _cmd_parse_test(args: argparse.Namespace) -> int:
    line = args.line
    if args.source == "auth":
        doc = LogParser.parse_auth_line(line)
    elif args.source == "web":
        doc = LogParser.parse_web_line(line)
    else:
        doc = LogParser.normalize_event({"message": line})
    print(json.dumps(doc, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Log-Based Intrusion Detection System (IDS)")
    parser.add_argument(
        "-c", "--config", default="config.yaml", help="Path to config.yaml (default: config.yaml)"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Start the real-time detection loop")
    run_p.add_argument("--once", action="store_true", help="Run a single detection cycle and exit")

    rep_p = sub.add_parser("report", help="Generate on-demand security reports")
    rep_p.add_argument(
        "--formats",
        nargs="+",
        choices=["html", "pdf", "csv", "json"],
        default=["html", "pdf", "csv", "json"],
        help="Report output formats",
    )
    rep_p.add_argument("--days", type=int, help="Lookback days (default from config)")
    rep_p.add_argument("--start", help="Start ISO-8601 timestamp")
    rep_p.add_argument("--end", help="End ISO-8601 timestamp")
    rep_p.add_argument("--title", help="Custom report title")
    rep_p.add_argument("--output-dir", help="Custom report output directory")
    rep_p.add_argument("--logo", help="Path to custom logo image (.png/.jpg)")
    rep_p.add_argument("--input-json", help="Read alerts from local JSON file instead of Elasticsearch")

    rules_p = sub.add_parser("rules", help="Inspect loaded Sigma rules and Elasticsearch queries")
    rules_p.add_argument("--format", choices=["lucene", "dsl", "esql"], help="Translation format")

    parse_p = sub.add_parser("parse-test", help="Parse a sample log line into ECS JSON")
    parse_p.add_argument("--source", choices=["auto", "auth", "web"], default="auto")
    parse_p.add_argument("line", help="Raw log line to parse")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "parse-test":
        return _cmd_parse_test(args)

    config = load_config(args.config)
    log_cfg = config.logging_cfg
    setup_logging(level=log_cfg.get("level", "INFO"), log_format=log_cfg.get("format", "json"))

    if args.command == "rules":
        return _cmd_rules(config, args)

    if args.command == "report":
        return asyncio.run(_cmd_report(config, args))

    if args.command == "run":
        orchestrator = IDSOrchestrator(config)

        async def _runner() -> None:
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, orchestrator.request_stop)
                except NotImplementedError:
                    # Windows event loops do not support add_signal_handler for SIGTERM
                    pass
            await orchestrator.run_forever(once=args.once)

        try:
            asyncio.run(_runner())
        except KeyboardInterrupt:
            orchestrator.request_stop()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
