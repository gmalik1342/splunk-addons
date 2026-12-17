"""KV Store access for the watchlist and the IP context collection (splunklib)."""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, Iterator, List, Optional

from . import ADDON_NAME, CONTEXT_COLLECTION, WATCHLIST_COLLECTION

PAGE = 50000
SAVE_BATCH = 1000


class KVCollections:
    """Thin wrapper so the collector can be tested with an in-memory fake."""

    def __init__(self, service: Any):
        self._watch = service.kvstore[WATCHLIST_COLLECTION].data
        self._context = service.kvstore[CONTEXT_COLLECTION].data

    @classmethod
    def connect(cls, session_key: str, scheme: str, host: str, port: int) -> "KVCollections":
        from splunklib import client  # imported here so the package imports outside Splunk

        service = client.connect(token=session_key, scheme=scheme, host=host, port=port,
                                 app=ADDON_NAME, owner="nobody", autologin=False)
        return cls(service)

    @staticmethod
    def _pages(data: Any, fields: str, query: Optional[Dict[str, Any]] = None) -> Iterator[Dict[str, Any]]:
        skip = 0
        extra = {"query": json.dumps(query)} if query else {}
        while True:
            rows = data.query(fields=fields, limit=PAGE, skip=skip, **extra)
            for row in rows:
                yield row
            if len(rows) < PAGE:
                return
            skip += PAGE

    def watchlist_ips(self, since: Optional[float] = None) -> Iterable[str]:
        """All watched IPs, or only those added after ``since`` (epoch seconds)."""
        query = {"first_added": {"$gt": since}} if since else None
        return (row.get("ip") for row in self._pages(self._watch, "ip", query) if row.get("ip"))

    def first_seen(self) -> Dict[str, float]:
        out: Dict[str, float] = {}
        for row in self._pages(self._context, "_key,first_seen"):
            try:
                out[row["_key"]] = float(row.get("first_seen"))
            except (KeyError, TypeError, ValueError):
                continue
        return out

    def save(self, docs: List[Dict[str, Any]]) -> None:
        for i in range(0, len(docs), SAVE_BATCH):
            self._context.batch_save(*docs[i:i + SAVE_BATCH])

    def delete_stale(self, feed: str, cutoff: int) -> int:
        query = {"$and": [{"feed": feed}, {"last_seen": {"$lt": cutoff}}]}
        stale = sum(1 for _ in self._pages(self._context, "_key", query))
        if stale:
            self._context.delete(query=json.dumps(query))
        return stale
