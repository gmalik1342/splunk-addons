"""One collection run: download the latest feed release and match it against the watchlist.

1. Read the feed metadata. If this release was already processed, only IPs added to the
   watchlist since the last scan are checked (a "rescan"), so a login from a known VPN does
   not wait for tomorrow's release; with no new IPs the run stops quietly.
2. Load the watchlist (IPs seen in your environment). If it is empty, stop without marking
   the release processed, so it is matched once the watchlist search has run.
3. Stream the file (gzip NDJSON, never written to disk). Lines are pre-filtered with a
   regex on "ip"/"network"; only matching lines are parsed.
4. Upsert matches into the context collection (key = the watched IP), keeping first_seen.
5. Full scans only: delete this feed's rows not refreshed within the retention period.
6. Record the release in the checkpoint and emit one run summary event.
"""

from __future__ import annotations

import gzip
import io
import json
import logging
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional

from .client import FEEDS, REALTIME_FEEDS
from .records import flatten
from .watchlist import WatchList

BATCH_SIZE = 1000
DEFAULT_RETENTION_DAYS = 30
MAX_RETENTION_DAYS = 365


@dataclass
class RunStats:
    feed: str
    status: str = "ok"
    mode: str = "full"
    location: str = ""
    feed_date: str = ""
    watchlist_size: int = 0
    lines: int = 0
    matched_ips: int = 0
    new_ips: int = 0
    deleted: int = 0
    bad_lines: int = 0
    duration_s: float = 0.0
    matched_by_category: Dict[str, int] = field(default_factory=dict)


def parse_retention(value: Optional[str]) -> int:
    if value in (None, ""):
        return DEFAULT_RETENTION_DAYS
    days = int(value)
    if not 1 <= days <= MAX_RETENTION_DAYS:
        raise ValueError("Retention must be between 1 and {} days.".format(MAX_RETENTION_DAYS))
    return days


def parse_feed(value: Optional[str]) -> str:
    feed = (value or "").strip()
    if feed not in FEEDS:
        raise ValueError("Feed must be one of: {}.".format(", ".join(FEEDS)))
    return feed


def iter_feed_lines(resp: Any, chunk: int = 1 << 20) -> Iterator[str]:
    """Lines of a feed file; handles gzip, or plain NDJSON if the server already decoded it."""
    raw = resp.raw
    try:
        raw.decode_content = False
    except AttributeError:
        pass
    stream: Any = io.BufferedReader(raw, buffer_size=chunk)
    if stream.peek(2)[:2] == b"\x1f\x8b":
        stream = gzip.GzipFile(fileobj=stream)
    for line in io.TextIOWrapper(stream, encoding="utf-8", errors="replace"):
        line = line.strip()
        if line:
            yield line


def collect(
    client: Any,
    feed: str,
    store: Any,
    state: Optional[Dict[str, Any]],
    save_state: Callable[[Dict[str, Any]], None],
    emit_run: Callable[[Dict[str, Any]], None],
    emit_match: Optional[Callable[[Dict[str, Any]], None]] = None,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    rescan_new_ips: bool = True,
    now: Callable[[], float] = time.time,
    logger: Optional[logging.Logger] = None,
) -> RunStats:
    log = logger or logging.getLogger(__name__)
    started = now()
    stats = RunStats(feed=feed)
    state = dict(state or {})

    meta = client.metadata(feed)
    stats.location, stats.feed_date = meta["location"], meta["date"]
    checked_at = int(now())
    if state.get("location") == meta["location"]:
        since = state.get("watch_checked_at")
        new_ips = list(store.watchlist_ips(since=since)) if rescan_new_ips and since else []
        if not new_ips:
            stats.status = "unchanged"
            log.info("feed=%s release %s already processed; no new watchlist IPs", feed, meta["location"])
            return stats  # no run event, so frequent polling stays quiet
        stats.mode = "rescan"
        watch = WatchList(new_ips)
    else:
        watch = WatchList(store.watchlist_ips())
    stats.watchlist_size = len(watch)
    if not watch:
        stats.status = "empty_watchlist"
        log.warning("feed=%s watchlist is empty: enable the 'Spur - Build watchlist' search; "
                    "release %s will be matched on a later run", feed, meta["location"])
        stats.duration_s = round(now() - started, 1)
        emit_run(asdict(stats))
        return stats

    first_seen = store.first_seen()
    run_time = now()
    batch: List[Dict[str, Any]] = []
    seen: set = set()

    def flush() -> None:
        if batch:
            store.save(batch)
            if emit_match:
                for doc in batch:
                    emit_match({k: v for k, v in doc.items() if k != "_key"})
            batch.clear()

    resp = client.open_feed(feed, meta["location"])
    try:
        for line in iter_feed_lines(resp):
            stats.lines += 1
            matched, network = watch.match_line(line)
            if not matched:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                stats.bad_lines += 1
                continue
            for ip in matched:
                doc = flatten(record, ip, feed, meta["date"], run_time, network=network)
                doc["first_seen"] = int(first_seen.get(ip, run_time))
                if ip not in seen:
                    seen.add(ip)
                    stats.matched_ips += 1
                    if ip not in first_seen:
                        stats.new_ips += 1
                    for cat in doc["category"]:
                        stats.matched_by_category[cat] = stats.matched_by_category.get(cat, 0) + 1
                batch.append(doc)
                if len(batch) >= BATCH_SIZE:
                    flush()
        flush()
    finally:
        resp.close()

    if stats.mode == "full":
        stats.deleted = store.delete_stale(feed, int(run_time - retention_days * 86400))
    state.update({"location": meta["location"], "date": meta["date"], "processed_at": int(run_time),
                  "watch_checked_at": checked_at})
    save_state(state)
    stats.duration_s = round(now() - started, 1)
    log.info("feed=%s mode=%s release=%s lines=%d watchlist=%d matched=%d new=%d deleted=%d in %.1fs",
             feed, stats.mode, meta["location"], stats.lines, stats.watchlist_size, stats.matched_ips,
             stats.new_ips, stats.deleted, stats.duration_s)
    emit_run(asdict(stats))
    return stats


def is_realtime(feed: str) -> bool:
    return feed in REALTIME_FEEDS
