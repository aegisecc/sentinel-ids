"""Loads and applies configurable MITRE ATT&CK mappings from YAML or JSON."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


class AttackMapper:
    """Maps Sigma rules, tags, or categories to MITRE ATT&CK technique records."""

    def __init__(self, mapping_path: str | Path) -> None:
        self.mapping_path = Path(mapping_path)
        self.techniques: dict[str, dict[str, Any]] = {}
        self.rule_map: dict[str, list[str]] = {}
        self.category_map: dict[str, list[str]] = {}
        self.load()

    def load(self) -> None:
        """Load mapping configuration from JSON or YAML file."""
        if not self.mapping_path.is_file():
            raise FileNotFoundError(f"MITRE ATT&CK mapping file not found: {self.mapping_path}")

        raw_text = self.mapping_path.read_text(encoding="utf-8")
        if self.mapping_path.suffix.lower() == ".json":
            data = json.loads(raw_text)
        else:
            data = yaml.safe_load(raw_text)

        if not isinstance(data, dict):
            raise ValueError("MITRE mapping file must contain a mapping object.")

        self.techniques = {
            str(k).upper(): dict(v)
            for k, v in (data.get("techniques") or {}).items()
            if isinstance(v, dict)
        }
        self.rule_map = {
            str(k): [str(t).upper() for t in v]
            for k, v in (data.get("rules") or {}).items()
            if isinstance(v, list)
        }
        self.category_map = {
            str(k): [str(t).upper() for t in v]
            for k, v in (data.get("categories") or {}).items()
            if isinstance(v, list)
        }
        logger.info(
            "Loaded MITRE ATT&CK mappings",
            extra={
                "path": str(self.mapping_path),
                "technique_count": len(self.techniques),
                "rule_mapping_count": len(self.rule_map),
            },
        )

    def map_rule(
        self,
        rule_id: str | None = None,
        rule_key: str | None = None,
        tags: list[str] | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return ordered, deduplicated ATT&CK technique records for a rule."""
        candidate_ids: list[str] = []

        for key in (rule_key, rule_id):
            if key and key in self.rule_map:
                candidate_ids.extend(self.rule_map[key])

        if category and category in self.category_map:
            candidate_ids.extend(self.category_map[category])

        for tag in tags or []:
            tag_lower = str(tag).lower()
            if tag_lower.startswith("attack.t"):
                tech_id = tag_lower.removeprefix("attack.").upper()
                candidate_ids.append(tech_id)

        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        for tid in candidate_ids:
            if tid in seen:
                continue
            seen.add(tid)
            entry = self.techniques.get(tid)
            if entry:
                results.append(
                    {
                        "technique_id": entry.get("technique_id", tid),
                        "technique_name": entry.get("technique_name", tid),
                        "tactic": entry.get("tactic", "Unknown"),
                        "url": entry.get("url") or self._default_url(tid),
                    }
                )
            else:
                results.append(
                    {
                        "technique_id": tid,
                        "technique_name": tid,
                        "tactic": self._infer_tactic_from_tags(tags or []),
                        "url": self._default_url(tid),
                    }
                )
        return results

    @staticmethod
    def _default_url(technique_id: str) -> str:
        if "." in technique_id:
            parent, sub = technique_id.split(".", 1)
            return f"https://attack.mitre.org/techniques/{parent}/{sub}/"
        return f"https://attack.mitre.org/techniques/{technique_id}/"

    @staticmethod
    def _infer_tactic_from_tags(tags: list[str]) -> str:
        for tag in tags:
            t = str(tag).lower()
            if t.startswith("attack.") and not t.startswith("attack.t"):
                return t.removeprefix("attack.").replace("_", " ").title()
        return "Unknown"
