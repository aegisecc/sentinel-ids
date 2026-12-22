"""Async Elasticsearch reader for Filebeat/Logstash logs and alert indexing."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, TypeVar

from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import TransportError

from ids.config import IDSConfig
from ids.ingestion.log_parser import LogParser

logger = logging.getLogger(__name__)
T = TypeVar("T")


class FilebeatReader:
    """Polls Elasticsearch on a time window with exponential backoff and deduplication."""

    def __init__(
        self,
        config: IDSConfig,
        client: AsyncElasticsearch | None = None,
    ) -> None:
        self.config = config
        self._es_cfg = config.elasticsearch
        self._ing_cfg = config.ingestion
        self._owns_client = client is None
        self.client = client or self._build_client()

        self.state_file: Path = config.resolve_path(
            self._ing_cfg.get("state_file", "./data/ids_state.json")
        )
        self._last_timestamp: str | None = None
        self._seen_ids: deque[str] = deque(maxlen=10000)
        self._seen_id_set: set[str] = set()
        self._load_state()

    def _build_client(self) -> AsyncElasticsearch:
        kwargs: dict[str, Any] = {
            "hosts": self._es_cfg["hosts"],
            "request_timeout": float(self._es_cfg.get("timeout_seconds", 10)),
            "verify_certs": bool(self._es_cfg.get("verify_certs", True)),
        }
        if self._es_cfg.get("ca_certs"):
            kwargs["ca_certs"] = str(self.config.resolve_path(self._es_cfg["ca_certs"]))

        if self._es_cfg.get("api_key"):
            kwargs["api_key"] = self._es_cfg["api_key"]
        elif self._es_cfg.get("username") and self._es_cfg.get("password"):
            kwargs["basic_auth"] = (self._es_cfg["username"], self._es_cfg["password"])

        return AsyncElasticsearch(**kwargs)

    def _load_state(self) -> None:
        if not self.state_file.is_file():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                ts = data.get("last_timestamp")
                if isinstance(ts, str) and ts:
                    self._last_timestamp = ts
                for doc_id in data.get("recent_ids", [])[-2000:]:
                    if isinstance(doc_id, str):
                        self._record_seen_id(doc_id)
        except Exception as exc:  # pragma: no cover - defensive state recovery
            logger.warning("Failed to load state file; starting fresh", extra={"error": str(exc)})

    def _save_state(self) -> None:
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "last_timestamp": self._last_timestamp,
                "recent_ids": list(self._seen_ids)[-2000:],
            }
            tmp_path = self.state_file.with_suffix(".tmp")
            tmp_path.write_text(json.dumps(payload), encoding="utf-8")
            tmp_path.replace(self.state_file)
        except Exception as exc:
            logger.warning("Failed to persist ingestion state", extra={"error": str(exc)})

    def _record_seen_id(self, doc_id: str) -> None:
        if doc_id in self._seen_id_set:
            return
        if len(self._seen_ids) == self._seen_ids.maxlen:
            evicted = self._seen_ids.popleft()
            self._seen_id_set.discard(evicted)
        self._seen_ids.append(doc_id)
        self._seen_id_set.add(doc_id)

    async def _with_retry(self, op_name: str, fn: Callable[[], Awaitable[T]]) -> T:
        max_retries = int(self._es_cfg.get("max_retries", 5))
        base_delay = float(self._es_cfg.get("retry_base_delay", 1.0))

        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                return await fn()
            except (ESConnectionError, TransportError, asyncio.TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt >= max_retries:
                    break
                delay = min(base_delay * (2**attempt), 30.0) + random.uniform(0.0, 0.3)
                logger.warning(
                    "Elasticsearch operation failed; retrying",
                    extra={
                        "operation": op_name,
                        "attempt": attempt + 1,
                        "max_retries": max_retries,
                        "retry_delay_s": round(delay, 2),
                        "error": str(exc),
                    },
                )
                await asyncio.sleep(delay)

        assert last_exc is not None
        logger.error(
            "Elasticsearch operation exhausted retries",
            extra={"operation": op_name, "error": str(last_exc)},
        )
        raise last_exc

    async def fetch_recent_logs(
        self,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Query Elasticsearch for new logs since last poll window and normalize to ECS."""
        end_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if self._last_timestamp:
            start_iso = self._last_timestamp
        else:
            lookback = int(self._ing_cfg.get("lookback_seconds", 60))
            start_iso = (end_dt - timedelta(seconds=lookback)).isoformat()
        end_iso = end_dt.isoformat()

        indices = ",".join(self._es_cfg.get("index_patterns", ["filebeat-*"]))
        batch_size = int(self._ing_cfg.get("batch_size", 500))

        query_body: dict[str, Any] = {
            "size": batch_size,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": start_iso,
                        "lte": end_iso,
                    }
                }
            },
        }

        resp = await self._with_retry(
            "search_logs",
            lambda: self.client.search(index=indices, body=query_body),
        )
        hits = resp.get("hits", {}).get("hits", [])
        events: list[dict[str, Any]] = []
        newest_ts = start_iso

        for hit in hits:
            doc_id = str(hit.get("_id", ""))
            if doc_id and doc_id in self._seen_id_set:
                continue

            source = hit.get("_source")
            if not isinstance(source, dict):
                continue

            normalized = LogParser.normalize_event(source)
            normalized["_id"] = doc_id
            normalized["_index"] = hit.get("_index", "")
            events.append(normalized)

            if doc_id:
                self._record_seen_id(doc_id)

            ts_val = normalized.get("@timestamp")
            if isinstance(ts_val, str) and ts_val > newest_ts:
                newest_ts = ts_val

        # Advance window cleanly
        self._last_timestamp = newest_ts if events else end_iso
        self._save_state()
        return events

    async def search_with_query(
        self,
        es_query: dict[str, Any],
        window_seconds: int = 60,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a translated Sigma Elasticsearch Query DSL query inside a time window."""
        end_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        start_dt = end_dt - timedelta(seconds=window_seconds)
        indices = ",".join(self._es_cfg.get("index_patterns", ["filebeat-*"]))
        batch_size = int(self._ing_cfg.get("batch_size", 500))

        base_query = es_query.get("query", es_query)
        body = {
            "size": batch_size,
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {
                "bool": {
                    "must": [base_query],
                    "filter": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": start_dt.isoformat(),
                                    "lte": end_dt.isoformat(),
                                }
                            }
                        }
                    ],
                }
            },
        }
        resp = await self._with_retry(
            "sigma_query_search",
            lambda: self.client.search(index=indices, body=body),
        )
        hits = resp.get("hits", {}).get("hits", [])
        results: list[dict[str, Any]] = []
        for hit in hits:
            src = hit.get("_source")
            if isinstance(src, dict):
                doc = LogParser.normalize_event(src)
                doc["_id"] = hit.get("_id", "")
                results.append(doc)
        return results

    async def index_alert(self, alert: dict[str, Any]) -> None:
        """Index an alert document into the dedicated ids-alerts-* index."""
        prefix = (
            self.config.alerting.get("channels", {})
            .get("elasticsearch", {})
            .get("index_prefix")
            or self._es_cfg.get("alerts_index_prefix", "ids-alerts")
        )
        date_suffix = datetime.now(timezone.utc).strftime("%Y.%m.%d")
        index_name = f"{prefix}-{date_suffix}"
        doc_id = alert.get("alert_id")

        await self._with_retry(
            "index_alert",
            lambda: self.client.index(index=index_name, id=doc_id, document=alert),
        )

    async def fetch_alerts(
        self,
        start_dt: datetime,
        end_dt: datetime,
        size: int = 5000,
    ) -> list[dict[str, Any]]:
        """Retrieve historical alerts from ids-alerts-* for reporting."""
        prefix = (
            self.config.alerting.get("channels", {})
            .get("elasticsearch", {})
            .get("index_prefix")
            or self._es_cfg.get("alerts_index_prefix", "ids-alerts")
        )
        body = {
            "size": size,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {
                "range": {
                    "timestamp": {
                        "gte": start_dt.astimezone(timezone.utc).isoformat(),
                        "lte": end_dt.astimezone(timezone.utc).isoformat(),
                    }
                }
            },
        }
        resp = await self._with_retry(
            "fetch_alerts",
            lambda: self.client.search(index=f"{prefix}-*", body=body),
        )
        return [
            hit["_source"]
            for hit in resp.get("hits", {}).get("hits", [])
            if isinstance(hit.get("_source"), dict)
        ]

    async def close(self) -> None:
        """Close underlying AsyncElasticsearch client if owned by this instance."""
        if self._owns_client and self.client is not None:
            await self.client.close()
