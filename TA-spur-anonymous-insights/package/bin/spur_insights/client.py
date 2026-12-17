"""HTTP client for the Spur data feeds (https://feeds.spur.us).

* GET /v2/<feed>/latest           Feed Metadata Object, e.g.
  {"json": {"location": "20250324/feed.json.gz", "date": "20250324", ...}}
  (the realtime feed returns {"location": "realtime/20250325/1300.json.gz", "date": ...},
  with or without the "json" wrapper)
* GET /v2/<feed family>/<location>   the gzip-compressed, newline-separated JSON feed file

Authentication is the ``Token`` header. Feed files redirect to a signed URL on
storage.googleapis.com; the redirect is followed by hand so the token is never
sent to the storage host. TLS is always verified.
"""

from __future__ import annotations

import logging
import random
import time
from typing import Any, Callable, Dict, Optional
from urllib.parse import quote, urljoin, urlparse

import requests

from . import USER_AGENT

FEEDS_BASE = "https://feeds.spur.us"
FEEDS = (
    "anonymous",
    "anonymous-ipv6",
    "anonymous-residential",
    "anonymous-residential-ipv6",
    "anonymous-residential/realtime",
)
REALTIME_FEEDS = frozenset({"anonymous-residential/realtime"})
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_REDIRECTS = 5

_ERROR_HINTS = {
    401: "The token is invalid, rotated or deleted.",
    403: "Access denied: the token needs permission for this data feed (a token with only Context API "
         "access is rejected by the feeds), or the subscription does not include this feed.",
    404: "Feed not found; check the feed type.",
}


class SpurApiError(Exception):
    """Raised when the Spur feeds API returns an error that should not be retried."""

    def __init__(self, status: int, message: str):
        super().__init__("HTTP {}: {}".format(status, message))
        self.status = status


def is_true(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y")


def build_proxies(proxy: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    """Build a requests ``proxies`` dict from the add-on proxy settings stanza."""
    if not proxy or not is_true(proxy.get("proxy_enabled")):
        return None
    host = (proxy.get("proxy_url") or "").strip()
    port = str(proxy.get("proxy_port") or "").strip()
    if not host or not port:
        return None
    proxy_type = (proxy.get("proxy_type") or "http").strip().lower()
    if proxy_type == "socks5":
        scheme = "socks5h" if is_true(proxy.get("proxy_rdns")) else "socks5"
    else:
        scheme = "http"
    auth = ""
    user = proxy.get("proxy_username")
    if user:
        auth = quote(user, safe="")
        password = proxy.get("proxy_password")
        if password:
            auth += ":" + quote(password, safe="")
        auth += "@"
    url = "{}://{}{}:{}".format(scheme, auth, host, port)
    return {"http": url, "https": url}


def feed_family(feed: str) -> str:
    """Path prefix of a feed's files: the realtime feed's files live under its parent feed."""
    return feed.split("/", 1)[0]


class FeedClient:
    def __init__(
        self,
        token: str,
        proxies: Optional[Dict[str, str]] = None,
        timeout: float = 300.0,
        max_retries: int = 5,
        backoff_cap: float = 120.0,
        session: Optional[requests.Session] = None,
        logger: Optional[logging.Logger] = None,
        sleep: Callable[[float], None] = time.sleep,
        base_url: str = FEEDS_BASE,
    ):
        if not token or not str(token).strip():
            raise ValueError("A Spur API token is required.")
        if not base_url.startswith("https://"):
            raise ValueError("Feeds base URL must use HTTPS.")
        self.base_url = base_url.rstrip("/")
        self._token = str(token).strip()
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff_cap = backoff_cap
        self._sleep = sleep
        self.log = logger or logging.getLogger(__name__)
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        if proxies:
            self.session.proxies.update(proxies)
            self.session.trust_env = False

    # -- public -------------------------------------------------------------
    def metadata(self, feed: str) -> Dict[str, str]:
        """Location and date of the feed's latest release."""
        if feed not in FEEDS:
            raise ValueError("Unknown feed type: {}".format(feed))
        resp = self._request("{}/v2/{}/latest".format(self.base_url, feed), stream=False)
        try:
            body = resp.json()
        except ValueError as exc:
            raise SpurApiError(resp.status_code, "Feed metadata is not valid JSON.") from exc
        meta = body.get("json", body) if isinstance(body, dict) else None
        if not isinstance(meta, dict) or not meta.get("location"):
            raise SpurApiError(resp.status_code, "Feed metadata has no location.")
        location = str(meta["location"]).lstrip("/")
        if ".." in location or "://" in location:
            raise SpurApiError(resp.status_code, "Unexpected feed location: {}".format(location[:100]))
        return {"location": location, "date": str(meta.get("date") or ""),
                "generated_at": str(meta.get("generated_at") or "")}

    def open_feed(self, feed: str, location: str) -> requests.Response:
        """Streaming response for a feed file (gzip-compressed NDJSON). Caller closes it."""
        url = "{}/v2/{}/{}".format(self.base_url, feed_family(feed), location)
        return self._request(url, stream=True)

    def test_connection(self) -> str:
        """Returns the first feed the token can read; raises SpurApiError otherwise."""
        last: Optional[SpurApiError] = None
        for feed in ("anonymous", "anonymous-residential"):
            try:
                self.metadata(feed)
                return feed
            except SpurApiError as exc:
                if exc.status not in (403, 404):
                    raise
                last = exc
        raise last  # type: ignore[misc]

    # -- transport ----------------------------------------------------------
    def _backoff(self, attempt: int, retry_after: Optional[str]) -> float:
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), self._backoff_cap)
            except ValueError:
                pass
        return min(self._backoff_cap, (2 ** attempt) * 5 + random.uniform(0, 1))  # noqa: S311 - jitter

    def _request(self, url: str, stream: bool) -> requests.Response:
        attempt = 0
        while True:
            try:
                resp = self._get_following_redirects(url, stream)
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt >= self._max_retries:
                    raise
                wait = self._backoff(attempt, None)
                self.log.warning("GET %s failed (%s); retrying in %.1fs", _path(url), type(exc).__name__, wait)
                self._sleep(wait)
                attempt += 1
                continue
            if resp.status_code in RETRYABLE_STATUS and attempt < self._max_retries:
                wait = self._backoff(attempt, resp.headers.get("Retry-After"))
                resp.close()
                self.log.warning("GET %s returned HTTP %s; retrying in %.1fs", _path(url), resp.status_code, wait)
                self._sleep(wait)
                attempt += 1
                continue
            if resp.status_code >= 400:
                message = _ERROR_HINTS.get(resp.status_code, resp.reason or "request failed")
                resp.close()
                raise SpurApiError(resp.status_code, message)
            return resp

    def _get_following_redirects(self, url: str, stream: bool) -> requests.Response:
        """Follow redirects manually; only send the token to the feeds host."""
        feeds_host = urlparse(self.base_url).hostname
        for _ in range(MAX_REDIRECTS + 1):
            parsed = urlparse(url)
            if parsed.scheme != "https":
                raise SpurApiError(0, "Refusing non-HTTPS redirect to {}".format(parsed.hostname))
            headers = {"Accept-Encoding": "identity"}
            if parsed.hostname == feeds_host:
                headers["Token"] = self._token
            resp = self.session.get(url, headers=headers, timeout=(30, self._timeout), stream=stream,
                                    allow_redirects=False, verify=True)
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                url = urljoin(url, resp.headers["Location"])
                resp.close()
                continue
            return resp
        raise SpurApiError(0, "Too many redirects")


def _path(url: str) -> str:
    """URL without query string (signed storage URLs carry credentials in the query)."""
    p = urlparse(url)
    return "{}://{}{}".format(p.scheme, p.hostname, p.path)
