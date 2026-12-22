"""Translates Sigma YAML rules to Elasticsearch queries (Lucene, DSL, ES|QL)."""

from __future__ import annotations

import logging
from typing import Any

from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend
from sigma.rule import SigmaRule

logger = logging.getLogger(__name__)


class RuleTranslator:
    """Translates pySigma SigmaRule objects to Elasticsearch query representations."""

    def __init__(self, query_format: str = "lucene") -> None:
        self.query_format = query_format.lower()
        if self.query_format not in ("lucene", "dsl", "esql"):
            raise ValueError(f"Unsupported query_format: {query_format!r}")
        self._lucene_backend = LuceneBackend()
        self._esql_backend = ESQLBackend()

    def translate_rule(self, rule: SigmaRule, query_format: str | None = None) -> Any:
        """Translate a SigmaRule into Lucene string, Elasticsearch Query DSL dict, or ES|QL."""
        fmt = (query_format or self.query_format).lower()
        if fmt == "esql":
            converted = self._esql_backend.convert_rule(rule)
            return converted[0] if converted else ""
        if fmt == "dsl":
            converted = self._lucene_backend.convert_rule(rule, output_format="dsl_lucene")
            return converted[0] if converted else {}
        if fmt == "lucene":
            converted = self._lucene_backend.convert_rule(rule)
            return converted[0] if converted else ""
        raise ValueError(f"Unsupported query_format: {fmt!r}")

    def translate_all(self, rule: SigmaRule) -> dict[str, Any]:
        """Return Lucene, Query DSL, and ES|QL translations for inspection or querying."""
        return {
            "lucene": self.translate_rule(rule, "lucene"),
            "dsl": self.translate_rule(rule, "dsl"),
            "esql": self.translate_rule(rule, "esql"),
        }
