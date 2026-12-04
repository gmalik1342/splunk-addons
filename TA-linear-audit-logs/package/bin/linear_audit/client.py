"""GraphQL client for the Linear audit log.

``POST https://api.linear.app/graphql`` with the query ``auditEntries``
(Enterprise; the API key must belong to a workspace owner). Personal API keys
are sent as ``Authorization: <key>``; OAuth access tokens as
``Authorization: Bearer <token>``.

``auditEntries(first, after, filter, orderBy)``: ``first`` 1-250, cursor
paging with ``pageInfo.endCursor`` / ``hasNextPage``, ``filter.createdAt``
``{gte, lt}`` selects a half-open time window, ``filter.type.in`` limits the
action types.

Rate limits (API key): 2,500 requests and 3,000,000 complexity points per
hour; a single query may not exceed 10,000 points. A limited request returns
HTTP 429 (older responses: 400) with ``extensions.code = RATELIMITED`` and a
``Retry-After`` header. TLS is always verified; rate limits, 5xx and
connection errors are retried with exponential backoff.
"""

from __future__ import annotations

import logging
import random
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote

import requests

from . import USER_AGENT

GRAPHQL_URL = "https://api.linear.app/graphql"
MAX_FIRST = 250
# 2,500 requests/hour per API key -> stay just under with 1.5 s spacing.
DEFAULT_MIN_INTERVAL_S = 1.5
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
RETRYABLE_CODES = frozenset({"RATELIMITED", "INTERNAL_SERVER_ERROR"})

AUDIT_QUERY = """
query AuditEntries($first: Int!, $after: String, $filter: AuditEntryFilter) {
  auditEntries(first: $first, after: $after, filter: $filter, orderBy: createdAt) {
    nodes {
      id
      type
      createdAt
      updatedAt
      actorId
      ip
      countryCode
      metadata
      requestInformation
      actor { id name displayName email }
      organization { id name urlKey }
    }
    pageInfo { hasNextPage endCursor }
  }
}
""".strip()

TEST_QUERY = """
query AuditTest {
  auditEntries(first: 1) { nodes { id } }
}
""".strip()

_ERROR_HINTS = {
    "AUTHENTICATION_ERROR": "Authentication failed; check the API key (create it under Settings > Account > "
                            "Security & access > Personal API keys).",
    "FORBIDDEN": "The key cannot read the audit log. Audit logs need a Linear Enterprise plan and a key created by a "
                 "workspace owner; a key restricted to specific permissions also needs Admin access.",
    "INVALID_INPUT": "Linear rejected the query parameters; check the start time and the type filter.",
    "GRAPHQL_VALIDATION_FAILED": "Linear rejected the query; the add-on may need an update for an API change.",
}
_STATUS_HINTS = {
    400: "Linear rejected the request.",
    401: _ERROR_HINTS["AUTHENTICATION_ERROR"],
    403: _ERROR_HINTS["FORBIDDEN"],
}


class LinearApiError(Exception):
    """Raised when the Linear API returns an error that should not be retried."""

    def __init__(self, status: int, message: str, code: Optional[str] = None):
        super().__init__("HTTP {}{}: {}".format(status, " " + code if code else "", message))
        self.status = status
        self.code = code


def is_true(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y")


def format_iso(epoch_s: float) -> str:
    """Epoch seconds -> RFC 3339 UTC with milliseconds."""
    ms = int(round(epoch_s * 1000))
    dt = datetime.fromtimestamp(ms // 1000, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "{:03d}Z".format(ms % 1000)


def auth_header(api_key: str) -> str:
    key = str(api_key).strip()
    if key.lower().startswith("bearer "):
        return "Bearer " + key[7:].strip()
    if key.startswith("lin_oauth_"):
        return "Bearer " + key
    return key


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


def _first_error(body: Any) -> Optional[Dict[str, Any]]:
    if isinstance(body, dict) and isinstance(body.get("errors"), list) and body["errors"]:
        err = body["errors"][0]
        return err if isinstance(err, dict) else {"message": str(err)}
    return None


def _error_code(err: Dict[str, Any]) -> Optional[str]:
    ext = err.get("extensions") or {}
    code = ext.get("code") if isinstance(ext, dict) else None
    return str(code) if code else None


class AuditLogClient:
    def __init__(
        self,
        api_key: str,
        url: str = GRAPHQL_URL,
        proxies: Optional[Dict[str, str]] = None,
        timeout: float = 120.0,
        max_retries: int = 6,
        backoff_cap: float = 120.0,
        min_interval_s: float = DEFAULT_MIN_INTERVAL_S,
        session: Optional[requests.Session] = None,
        logger: Optional[logging.Logger] = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        if not api_key or not str(api_key).strip():
            raise ValueError("API key is required.")
        if not url.startswith("https://"):
            raise ValueError("API URL must use HTTPS.")
        self.url = url
        self._auth = auth_header(api_key)
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff_cap = backoff_cap
        self._min_interval = min_interval_s
        self._sleep = sleep
        self._monotonic = monotonic
        self._last_request: Optional[float] = None
        self.log = logger or logging.getLogger(__name__)
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        if proxies:
            self.session.proxies.update(proxies)
            # Do not let environment proxy variables override explicit settings.
            self.session.trust_env = False

    # -- public -------------------------------------------------------------
    def list_audit_entries(
        self,
        start_s: float,
        end_s: float,
        after: Optional[str] = None,
        first: int = MAX_FIRST,
        types: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """One page of audit entries with createdAt in [start_s, end_s).

        Returns ``{"nodes": [...], "hasNextPage": bool, "endCursor": str|None}``.
        """
        if end_s <= start_s:
            raise ValueError("end_s must be after start_s.")
        flt: Dict[str, Any] = {"createdAt": {"gte": format_iso(start_s), "lt": format_iso(end_s)}}
        if types:
            flt["type"] = {"in": list(types)}
        variables: Dict[str, Any] = {"first": max(1, min(int(first), MAX_FIRST)), "filter": flt}
        if after:
            variables["after"] = after
        data = self._query(AUDIT_QUERY, variables)
        conn = data.get("auditEntries") if isinstance(data, dict) else None
        if not isinstance(conn, dict) or not isinstance(conn.get("nodes"), list):
            raise LinearApiError(200, "Unexpected auditEntries response format.")
        info = conn.get("pageInfo") or {}
        return {
            "nodes": conn["nodes"],
            "hasNextPage": bool(info.get("hasNextPage")),
            "endCursor": info.get("endCursor"),
        }

    def test_connection(self) -> None:
        data = self._query(TEST_QUERY, {})
        conn = data.get("auditEntries") if isinstance(data, dict) else None
        if not isinstance(conn, dict):
            raise LinearApiError(200, "Unexpected auditEntries response format.")

    # -- transport ----------------------------------------------------------
    def _backoff(self, attempt: int, retry_after: Optional[str]) -> float:
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), self._backoff_cap)
            except ValueError:
                pass
        return min(self._backoff_cap, (2 ** attempt) + random.uniform(0, 1))  # noqa: S311 - jitter

    def _throttle(self) -> None:
        if self._last_request is not None and self._min_interval > 0:
            wait = self._min_interval - (self._monotonic() - self._last_request)
            if wait > 0:
                self._sleep(wait)
        self._last_request = self._monotonic()

    def _retry(self, attempt: int, retry_after: Optional[str], why: str) -> bool:
        if attempt >= self._max_retries:
            return False
        wait = self._backoff(attempt, retry_after)
        self.log.warning("Linear API %s; retrying in %.1fs", why, wait)
        self._sleep(wait)
        return True

    def _query(self, query: str, variables: Dict[str, Any]) -> Dict[str, Any]:
        headers = {
            "Authorization": self._auth,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = {"query": query, "variables": variables}
        attempt = 0
        while True:
            self._throttle()
            try:
                resp = self.session.post(self.url, json=payload, headers=headers,
                                         timeout=self._timeout, verify=True)
            except (requests.ConnectionError, requests.Timeout) as exc:
                if self._retry(attempt, None, "request failed ({})".format(type(exc).__name__)):
                    attempt += 1
                    continue
                raise

            try:
                body = resp.json()
            except ValueError:
                body = None
            err = _first_error(body)
            code = _error_code(err) if err else None

            retryable = resp.status_code in RETRYABLE_STATUS or code in RETRYABLE_CODES
            if retryable:
                why = "returned HTTP {}{}".format(resp.status_code, " " + code if code else "")
                if self._retry(attempt, resp.headers.get("Retry-After"), why):
                    attempt += 1
                    continue

            if err is not None or resp.status_code >= 400:
                message = _ERROR_HINTS.get(code or "") or _STATUS_HINTS.get(resp.status_code) \
                    or (resp.reason or "request failed")
                detail = (err or {}).get("message")
                if detail:
                    message = "{} API says: {}".format(message, str(detail)[:300])
                raise LinearApiError(resp.status_code, message, code)

            if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
                raise LinearApiError(resp.status_code, "Response is not a GraphQL data object.")
            return body["data"]
