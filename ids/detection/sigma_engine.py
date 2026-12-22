"""Sigma rule loader and real-time event evaluator."""

from __future__ import annotations

import logging
import re
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from sigma.rule import SigmaRule

from ids.config import IDSConfig
from ids.detection.rule_translator import RuleTranslator
from ids.ingestion.log_parser import _deep_get
from ids.mitre.attack_mapper import AttackMapper

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(
    r"\(|\)|\band\b|\bor\b|\bnot\b|\b1 of [a-zA-Z0-9_*]+\b|\ball of [a-zA-Z0-9_*]+\b|[a-zA-Z0-9_]+",
    re.IGNORECASE,
)


@dataclass
class LoadedRule:
    """Holds a parsed SigmaRule plus metadata, translations, and threshold settings."""

    rule: SigmaRule
    raw_dict: dict[str, Any]
    source_file: Path
    rule_key: str
    category: str | None
    severity: str
    translations: dict[str, Any]
    aggregation: dict[str, Any] | None


def _parse_event_timestamp(ts_val: Any) -> datetime:
    if isinstance(ts_val, datetime):
        return ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
    if isinstance(ts_val, str) and ts_val:
        try:
            iso = ts_val.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _match_field_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    """Evaluate a single Sigma field expectation against an ECS field value."""
    if actual is None:
        return False

    if isinstance(actual, list):
        return any(_match_field_value(item, expected, modifiers) for item in actual)

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_match_field_value(actual, exp, modifiers) for exp in expected)
        return any(_match_field_value(actual, exp, modifiers) for exp in expected)

    if "re" in modifiers:
        pattern = str(expected)
        if len(pattern) > 512:
            raise ValueError("Regex pattern exceeds safe length limit.")
        return re.search(pattern, str(actual)) is not None

    if isinstance(expected, bool) or isinstance(expected, (int, float)):
        if isinstance(actual, (int, float)) and not isinstance(actual, bool):
            return actual == expected
        return str(actual).lower() == str(expected).lower()

    actual_str = str(actual)
    expected_str = str(expected)

    if "cased" not in modifiers:
        actual_cmp = actual_str.lower()
        expected_cmp = expected_str.lower()
    else:
        actual_cmp = actual_str
        expected_cmp = expected_str

    if "contains" in modifiers:
        return expected_cmp in actual_cmp
    if "startswith" in modifiers:
        return actual_cmp.startswith(expected_cmp)
    if "endswith" in modifiers:
        return actual_cmp.endswith(expected_cmp)

    # Support Sigma '*' / '?' wildcards when no explicit string modifier is set
    if "*" in expected_cmp or "?" in expected_cmp:
        escaped = re.escape(expected_cmp).replace(r"\*", ".*").replace(r"\?", ".")
        return re.fullmatch(escaped, actual_cmp, re.DOTALL) is not None

    return actual_cmp == expected_cmp


def _eval_selection(selection: Any, event: dict[str, Any]) -> bool:
    """Evaluate a Sigma detection selection (dict or list of dicts)."""
    if isinstance(selection, list):
        return any(_eval_selection(item, event) for item in selection)
    if not isinstance(selection, dict):
        return False

    for raw_field, expected in selection.items():
        parts = str(raw_field).split("|")
        field_name = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        actual = _deep_get(event, field_name)
        if not _match_field_value(actual, expected, modifiers):
            return False
    return True


def _eval_condition(condition: str, detections: dict[str, Any], event: dict[str, Any]) -> bool:
    """Safely evaluate a Sigma boolean condition expression without eval()."""
    tokens = _TOKEN_RE.findall(condition)
    if not tokens:
        return False

    selection_cache: dict[str, bool] = {}

    def eval_sel(name: str) -> bool:
        if name not in selection_cache:
            if name not in detections:
                selection_cache[name] = False
            else:
                selection_cache[name] = _eval_selection(detections[name], event)
        return selection_cache[name]

    def expand_wildcard(pattern: str) -> list[str]:
        if pattern == "them":
            return [k for k in detections if not k.startswith("timeframe")]
        regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
        return [k for k in detections if re.match(regex, k)]

    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (p := peek()) and p.lower() == "or":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (p := peek()) and p.lower() == "and":
            consume()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if (p := peek()) and p.lower() == "not":
            consume()
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        tok = peek()
        if tok is None:
            return False
        if tok == "(":
            consume()
            val = parse_or()
            if peek() == ")":
                consume()
            return val
        consume()
        low = tok.lower()
        if low.startswith("1 of "):
            pat = tok[5:].strip()
            return any(eval_sel(name) for name in expand_wildcard(pat))
        if low.startswith("all of "):
            pat = tok[7:].strip()
            names = expand_wildcard(pat)
            return bool(names) and all(eval_sel(name) for name in names)
        return eval_sel(tok)

    return parse_or()


class SigmaEngine:
    """Loads Sigma .yml rules, translates them for Elasticsearch, and evaluates events."""

    def __init__(
        self,
        config: IDSConfig,
        attack_mapper: AttackMapper | None = None,
        translator: RuleTranslator | None = None,
    ) -> None:
        self.config = config
        self.det_cfg = config.detection
        self.rules_dir = config.resolve_path(self.det_cfg.get("sigma_rules_dir", "./sigma_rules"))
        self.translator = translator or RuleTranslator(
            query_format=self.det_cfg.get("query_format", "lucene")
        )
        mapping_path = config.resolve_path(
            config.mitre.get("mapping_file", "./mitre_mapping.yaml")
        )
        self.attack_mapper = attack_mapper or AttackMapper(mapping_path)
        self.rules: list[LoadedRule] = []

        # Sliding windows for threshold aggregations: (rule_id, group_value) -> deque[datetime]
        self._agg_windows: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
        # Cooldown deduplication: (rule_id, group_value) -> last_alert_datetime
        self._alert_cooldowns: dict[tuple[str, str], datetime] = {}

        self.load_rules()

    def load_rules(self) -> list[LoadedRule]:
        """Load and translate all .yml/.yaml Sigma rules from rules_dir."""
        if not self.rules_dir.is_dir():
            raise FileNotFoundError(f"Sigma rules directory not found: {self.rules_dir}")

        loaded: list[LoadedRule] = []
        rule_files = sorted(
            p for p in self.rules_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
        )
        for path in rule_files:
            try:
                raw_dict = yaml.safe_load(path.read_text(encoding="utf-8"))
                if not isinstance(raw_dict, dict):
                    logger.warning("Skipping non-mapping Sigma rule file", extra={"file": str(path)})
                    continue
                sigma_rule = SigmaRule.from_dict(raw_dict)
                x_ids = raw_dict.get("x_ids") if isinstance(raw_dict.get("x_ids"), dict) else {}
                rule_key = str(x_ids.get("rule_key") or path.stem)
                category = x_ids.get("category")
                aggregation = x_ids.get("aggregation") if isinstance(x_ids.get("aggregation"), dict) else None
                severity = sigma_rule.level.name.lower() if sigma_rule.level else "medium"
                if severity == "informational":
                    severity = "low"

                translations = self.translator.translate_all(sigma_rule)
                loaded.append(
                    LoadedRule(
                        rule=sigma_rule,
                        raw_dict=raw_dict,
                        source_file=path,
                        rule_key=rule_key,
                        category=str(category) if category else None,
                        severity=severity,
                        translations=translations,
                        aggregation=aggregation,
                    )
                )
            except Exception as exc:
                logger.error(
                    "Failed to load Sigma rule",
                    extra={"file": str(path), "error": str(exc)},
                )

        self.rules = loaded
        logger.info(
            "Loaded Sigma rules",
            extra={"rules_dir": str(self.rules_dir), "count": len(self.rules)},
        )
        return self.rules

    def get_translated_queries(self, query_format: str | None = None) -> list[dict[str, Any]]:
        """Return translated Elasticsearch queries for all loaded rules."""
        fmt = (query_format or self.translator.query_format).lower()
        return [
            {
                "rule_id": str(lr.rule.id),
                "rule_name": lr.rule.title,
                "severity": lr.severity,
                "query": lr.translations.get(fmt),
            }
            for lr in self.rules
        ]

    def evaluate_event(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Evaluate a single normalized ECS event against all loaded Sigma rules."""
        alerts: list[dict[str, Any]] = []
        event_ts = _parse_event_timestamp(event.get("@timestamp"))

        for lr in self.rules:
            detections = lr.raw_dict.get("detection", {})
            if not isinstance(detections, dict):
                continue
            condition = detections.get("condition", "")
            if isinstance(condition, list):
                condition = condition[0] if condition else ""
            if not condition:
                continue

            if not _eval_condition(str(condition), detections, event):
                continue

            matched_count = 1
            group_val = str(_deep_get(event, "source.ip") or "unknown")

            if lr.aggregation:
                group_field = str(lr.aggregation.get("group_by", "source.ip"))
                group_val = str(_deep_get(event, group_field) or "unknown")
                threshold_key = lr.aggregation.get("threshold_key")
                thresholds = self.det_cfg.get("thresholds", {}).get(threshold_key, {})
                window_s = int(
                    thresholds.get(
                        "window_seconds",
                        lr.aggregation.get("default_window_seconds", 60),
                    )
                )
                req_count = int(
                    thresholds.get(
                        "failure_count",
                        lr.aggregation.get("default_count", 5),
                    )
                )

                win_key = (str(lr.rule.id), group_val)
                dq = self._agg_windows[win_key]
                dq.append(event_ts)
                cutoff = event_ts - timedelta(seconds=window_s)
                while dq and dq[0] < cutoff:
                    dq.popleft()

                matched_count = len(dq)
                if matched_count < req_count:
                    continue

            # Deduplication cooldown check per (rule_id, group_val)
            cooldown_s = int(self.det_cfg.get("dedup_cooldown_seconds", 60))
            cd_key = (str(lr.rule.id), group_val)
            last_alert = self._alert_cooldowns.get(cd_key)
            if last_alert and (event_ts - last_alert).total_seconds() < cooldown_s:
                continue
            self._alert_cooldowns[cd_key] = event_ts

            alert = self._build_alert(lr, event, event_ts, matched_count)
            alerts.append(alert)

        return alerts

    def evaluate_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Evaluate a batch of ECS events in chronological order."""
        all_alerts: list[dict[str, Any]] = []
        for ev in events:
            all_alerts.extend(self.evaluate_event(ev))
        return all_alerts

    def _build_alert(
        self,
        lr: LoadedRule,
        event: dict[str, Any],
        event_ts: datetime,
        matched_count: int,
    ) -> dict[str, Any]:
        tags = [str(t) for t in (lr.rule.tags or [])]
        mitre = self.attack_mapper.map_rule(
            rule_id=str(lr.rule.id) if lr.rule.id else None,
            rule_key=lr.rule_key,
            tags=tags,
            category=lr.category,
        )

        source_ip = _deep_get(event, "source.ip") or "unknown"
        destination = (
            _deep_get(event, "destination.ip")
            or _deep_get(event, "destination.domain")
            or _deep_get(event, "host.name")
            or _deep_get(event, "url.path")
            or "localhost"
        )
        raw_excerpt = (
            _deep_get(event, "event.original")
            or _deep_get(event, "message")
            or _deep_get(event, "url.original")
            or ""
        )
        raw_excerpt = str(raw_excerpt)[:1000]

        query_fmt = self.translator.query_format
        return {
            "alert_id": str(uuid.uuid4()),
            "timestamp": event_ts.astimezone(timezone.utc).isoformat(),
            "source_ip": str(source_ip),
            "destination": str(destination),
            "rule_id": str(lr.rule.id),
            "rule_key": lr.rule_key,
            "rule_name": lr.rule.title,
            "severity": lr.severity,
            "raw_log_excerpt": raw_excerpt,
            "mitre_attack": mitre,
            "user_name": _deep_get(event, "user.name"),
            "url_path": _deep_get(event, "url.path"),
            "matched_count": matched_count,
            "translated_query_format": query_fmt,
            "translated_query": lr.translations.get(query_fmt),
        }
