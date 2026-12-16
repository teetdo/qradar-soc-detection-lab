"""Building blocks shared by every provider.

Status values (never guess a verdict):

* ``OK``             - the provider answered with data.
* ``NOT_FOUND``      - the provider answered "I have no record of this IOC".
                       This is *not* the same as harmless.
* ``NOT_APPLICABLE`` - we deliberately did not ask (private IP, unsupported
                       IOC type for this provider).
* ``UNKNOWN``        - we could not get an answer (no API key, timeout,
                       HTTP error, rate limit, bad JSON). Risk must stay
                       unknown, never zero.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import sqlite3
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

log = logging.getLogger(__name__)

OK = "OK"
NOT_FOUND = "NOT_FOUND"
NOT_APPLICABLE = "NOT_APPLICABLE"
UNKNOWN = "UNKNOWN"

USER_AGENT = "ti-platform/0.2 (SOC lab)"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class EnrichmentResult:
    """What one provider said about one IOC."""

    provider: str
    ioc_type: str
    value: str
    status: str
    queried_at: Optional[str] = None
    reason: Optional[str] = None        # why NOT_APPLICABLE / UNKNOWN
    fields: Dict[str, Any] = field(default_factory=dict)
    cached: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------- HTTP
@dataclass
class HttpResponse:
    status: int
    body: str
    headers: Dict[str, str]


# A transport is "a function that performs a GET". Tests replace it with a
# fake one so the test suite never touches the network or spends API quota.
Transport = Callable[[str, Dict[str, str], float], HttpResponse]


class TransportError(Exception):
    """Network-level failure: DNS, refused connection, timeout."""


def urllib_transport(url: str, headers: Dict[str, str], timeout: float) -> HttpResponse:
    """Real HTTPS GET using only the standard library."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
            return HttpResponse(resp.status, resp.read().decode("utf-8", "replace"),
                                dict(resp.headers))
    except urllib.error.HTTPError as exc:  # 4xx / 5xx still carry a body
        body = exc.read().decode("utf-8", "replace") if exc.fp else ""
        return HttpResponse(exc.code, body, dict(exc.headers or {}))
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
        raise TransportError(str(getattr(exc, "reason", exc))) from exc


# ---------------------------------------------------------------- rate limit
class RateLimiter:
    """Wait so that two calls are at least ``min_interval`` seconds apart.

    VirusTotal public API: 4 requests/minute -> 15 s between calls.
    """

    def __init__(self, min_interval: float,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.min_interval = min_interval
        self._clock = clock
        self._sleep = sleep
        self._last: Optional[float] = None

    def wait(self) -> None:
        if self._last is not None:
            remaining = self.min_interval - (self._clock() - self._last)
            if remaining > 0:
                log.info("rate limit: waiting %.1f s", remaining)
                self._sleep(remaining)
        self._last = self._clock()


# ---------------------------------------------------------------- cache
class ResultCache:
    """SQLite cache of provider answers, so re-runs do not spend quota.

    Only ``OK`` and ``NOT_FOUND`` answers are cached. ``UNKNOWN`` (errors) are
    retried next time.
    """

    def __init__(self, path: Path, ttl_hours: float = 24.0) -> None:
        self.path = Path(path)
        self.ttl_seconds = ttl_hours * 3600
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.path))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS results ("
            " provider TEXT, ioc_type TEXT, value TEXT,"
            " stored_at REAL, result_json TEXT,"
            " PRIMARY KEY (provider, ioc_type, value))"
        )

    def get(self, provider: str, ioc_type: str, value: str) -> Optional[EnrichmentResult]:
        row = self._db.execute(
            "SELECT stored_at, result_json FROM results"
            " WHERE provider=? AND ioc_type=? AND value=?",  # parameters, never string-formatted SQL
            (provider, ioc_type, value),
        ).fetchone()
        if not row or time.time() - row[0] > self.ttl_seconds:
            return None
        result = EnrichmentResult(**json.loads(row[1]))
        result.cached = True
        return result

    def put(self, result: EnrichmentResult) -> None:
        if result.status not in (OK, NOT_FOUND):
            return
        self._db.execute(
            "INSERT OR REPLACE INTO results VALUES (?, ?, ?, ?, ?)",
            (result.provider, result.ioc_type, result.value, time.time(),
             json.dumps(result.to_dict())),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()


# ---------------------------------------------------------------- provider base
class Provider:
    """Common logic: key check, rate limit, HTTP call, error -> UNKNOWN."""

    name = "base"
    env_key = ""
    supported_types: Tuple[str, ...] = ()
    public_ip_only = True

    def __init__(self, api_key: Optional[str] = None,
                 transport: Transport = urllib_transport,
                 rate_limiter: Optional[RateLimiter] = None,
                 timeout: float = 20.0) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get(self.env_key, "")
        self.transport = transport
        self.rate_limiter = rate_limiter or RateLimiter(0)
        self.timeout = timeout
        self.disabled_reason: Optional[str] = None  # set after 401/429

    # -- to be implemented by each provider
    def build_request(self, ioc_type: str, value: str) -> Tuple[str, Dict[str, str]]:
        raise NotImplementedError

    def parse(self, ioc_type: str, value: str, response: HttpResponse) -> EnrichmentResult:
        raise NotImplementedError

    # -- shared flow
    def _result(self, ioc_type: str, value: str, status: str, **kw: Any) -> EnrichmentResult:
        return EnrichmentResult(self.name, ioc_type, value, status, **kw)

    def applicability(self, ioc_type: str, scope: Optional[str]) -> Optional[str]:
        """Return a reason string if we must not query this IOC."""
        if ioc_type not in self.supported_types:
            return f"{self.name} does not support {ioc_type}"
        if ioc_type == "ipv4" and self.public_ip_only and scope != "public":
            return f"{scope or 'non-public'} IP: no public reputation exists"
        return None

    def lookup(self, ioc_type: str, value: str, scope: Optional[str] = None) -> EnrichmentResult:
        reason = self.applicability(ioc_type, scope)
        if reason:
            return self._result(ioc_type, value, NOT_APPLICABLE, reason=reason)
        if not self.api_key:
            return self._result(ioc_type, value, UNKNOWN,
                                reason=f"no API key (set {self.env_key})")
        if self.disabled_reason:
            return self._result(ioc_type, value, UNKNOWN, reason=self.disabled_reason)

        url, headers = self.build_request(ioc_type, value)
        self.rate_limiter.wait()
        queried_at = utc_now()
        try:
            response = self.transport(url, headers, self.timeout)
        except TransportError as exc:
            log.warning("%s %s: network error: %s", self.name, value, exc)
            return self._result(ioc_type, value, UNKNOWN, queried_at=queried_at,
                                reason=f"network error: {exc}")

        if response.status in (401, 403):
            self.disabled_reason = f"HTTP {response.status}: API key rejected"
        elif response.status == 429:
            retry = response.headers.get("Retry-After")
            self.disabled_reason = "HTTP 429: quota exceeded" + (
                f" (retry after {retry} s)" if retry else "")
        if self.disabled_reason and response.status in (401, 403, 429):
            log.error("%s disabled for this run: %s", self.name, self.disabled_reason)
            return self._result(ioc_type, value, UNKNOWN, queried_at=queried_at,
                                reason=self.disabled_reason)
        try:
            result = self.parse(ioc_type, value, response)
        except (ValueError, KeyError, TypeError) as exc:
            log.warning("%s %s: unexpected response: %s", self.name, value, exc)
            result = self._result(ioc_type, value, UNKNOWN,
                                  reason=f"HTTP {response.status}: unexpected response ({exc})")
        result.queried_at = queried_at
        return result
