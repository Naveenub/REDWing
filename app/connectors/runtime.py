"""Auth and secret handling, redaction, retry, rate limiting, and the HTTP transport. No third-party dependencies."""
from __future__ import annotations

import json
import os
import random
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol
from urllib.parse import urlencode, urlparse

from app.config import settings
from app.connectors.base import ConnectorError, ErrorKind, Request, Response

MAX_BODY = 5 * 1024 * 1024


# ------------------------------------------------------------------ secrets and auth
class SecretStore(Protocol):
    def get(self, ref: str) -> str | None: ...


class EnvSecretStore:
    """Resolves a secret reference to the environment variable REDWING_SECRET_<REF>. Vault/KMS stores are planned."""

    prefix = "REDWING_SECRET_"

    @classmethod
    def var(cls, ref: str) -> str:
        return cls.prefix + re.sub(r"[^A-Za-z0-9]", "_", ref).upper()

    def get(self, ref: str) -> str | None:
        return os.environ.get(self.var(ref)) or None


class Redactor:
    """Removes secrets (and any credential-looking header text) from anything that may be stored, logged or returned."""

    _PATTERNS = [re.compile(r"(?i)\b(SSWS|Bearer|ApiKey|Basic)\s+[A-Za-z0-9._~+/=\-]{6,}"),
                 re.compile(r"(?i)(authorization|x-api-key|api[_-]?key|token|secret|password)(\"?\s*[:=]\s*\"?)[^\s\",;]{4,}")]

    def __init__(self, secrets: list[str] | None = None):
        self.secrets = sorted({s for s in (secrets or []) if s and len(s) >= 4}, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for s in self.secrets:
            text = text.replace(s, "[REDACTED]")
        text = self._PATTERNS[0].sub(lambda m: f"{m.group(1)} [REDACTED]", text)
        return self._PATTERNS[1].sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)


@dataclass
class Auth:
    """Applies a credential to a request. Only the reference is ever stored; the value is resolved at call time."""

    scheme: str
    secret_ref: str | None
    store: SecretStore = field(default_factory=EnvSecretStore)
    _token: str | None = None

    def resolve(self) -> str:
        if not self.secret_ref:
            raise ConnectorError(ErrorKind.CONFIG, "live mode needs a secret reference")
        token = self.store.get(self.secret_ref)
        if not token:
            raise ConnectorError(ErrorKind.CONFIG, f"secret is not available; set {EnvSecretStore.var(self.secret_ref)}")
        self._token = token
        return token

    def secrets(self) -> list[str]:
        return [self._token] if self._token else []

    def apply(self, req: Request) -> Request:
        token = self.resolve()
        return Request(req.method, req.url, req.params, {**req.headers, "Authorization": f"{self.scheme} {token}"}, req.body, req.cursor)


# ------------------------------------------------------------------ host policy
def check_host(base_url: str) -> None:
    """Default-deny egress: https only (http to loopback in tests), and the host must be explicitly allowed."""
    u = urlparse(base_url)
    host = (u.hostname or "").lower()
    hostport = f"{host}:{u.port}" if u.port else host
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and loopback and settings.connector_allow_http_loopback):
        raise ConnectorError(ErrorKind.CONFIG, "live connectors must use https")
    allowed = {h.strip().lower() for h in settings.connector_allowed_hosts.split(",") if h.strip()}
    if host not in allowed and hostport not in allowed:
        raise ConnectorError(ErrorKind.CONFIG, "host is not in IC_CONNECTOR_ALLOWED_HOSTS; live connectors are default-deny")


# ------------------------------------------------------------------ transport
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # a redirect could leave the allowed host list
        return None


def _headers(msg) -> dict[str, str]:
    """Lower-cased headers; repeated headers (Okta sends several Link headers) are joined with ', '."""
    out: dict[str, str] = {}
    for k, v in msg.items():
        out[k.lower()] = f"{out[k.lower()]}, {v}" if k.lower() in out else v
    return out


class HttpTransport:
    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def send(self, req: Request) -> Response:
        url = req.url + (("&" if "?" in req.url else "?") + urlencode(req.params, doseq=True) if req.params else "")
        r = urllib.request.Request(url, data=req.body, method=req.method, headers=dict(req.headers))
        try:
            with self._opener.open(r, timeout=self.timeout) as resp:
                return Response(resp.status, _headers(resp.headers), resp.read(MAX_BODY + 1)[:MAX_BODY])
        except urllib.error.HTTPError as e:
            return Response(e.code, _headers(e.headers), (e.read(MAX_BODY) if e.fp else b""))
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            raise ConnectorError(ErrorKind.TRANSIENT, f"network error: {type(getattr(e, 'reason', e)).__name__}")  # class name only: never echoes URLs or headers


class FixtureTransport:
    """SIMULATED. Replays recorded pages keyed by the requested cursor. Never touches the network."""

    def __init__(self, adapter, pages: list[dict]):
        self.adapter = adapter
        self.by_cursor = {p.get("cursor_in"): p for p in pages}
        self.calls: list[Request] = []

    def send(self, req: Request) -> Response:
        self.calls.append(req)
        page = self.by_cursor.get(req.cursor)
        if page is None:
            return Response(400, {}, json.dumps({"error": f"fixture has no page for cursor {req.cursor!r}"}).encode())
        return self.adapter.encode_fixture_page(page["events"], page.get("next"))


# ------------------------------------------------------------------ status mapping, retry, rate limit
def raise_for_status(resp: Response, now: Callable[[], float] = time.time) -> None:
    s = resp.status
    if 200 <= s < 300:
        return
    if s < 400:  # redirects are never followed (they could leave the allowed host list), so they are errors
        raise ConnectorError(ErrorKind.BAD_REQUEST, f"unexpected redirect or non-success status (HTTP {s}); redirects are not followed", status=s)
    retry_after = None
    if "retry-after" in resp.headers:
        try:
            retry_after = float(resp.headers["retry-after"])
        except ValueError:
            pass
    elif "x-rate-limit-reset" in resp.headers:
        try:
            retry_after = max(0.0, float(resp.headers["x-rate-limit-reset"]) - now())
        except ValueError:
            pass
    if s in (401, 403):
        raise ConnectorError(ErrorKind.AUTH, f"authentication or authorization failed (HTTP {s})", status=s)
    if s == 429:
        raise ConnectorError(ErrorKind.RATE_LIMITED, "rate limited by the remote API (HTTP 429)", retry_after=retry_after, status=s)
    if s >= 500 or s == 408:
        raise ConnectorError(ErrorKind.TRANSIENT, f"remote API error (HTTP {s})", status=s)
    raise ConnectorError(ErrorKind.BAD_REQUEST, f"request rejected (HTTP {s})", status=s)


@dataclass
class RetryPolicy:
    max_attempts: int = 4
    base_delay: float = 0.5
    max_delay: float = 30.0
    deadline_s: float = 120.0
    jitter: float = 0.2


@dataclass
class RetryStats:
    retries: int = 0
    waited_s: float = 0.0


def call_with_retry(fn: Callable[[], object], policy: RetryPolicy, stats: RetryStats, *, sleeper: Callable[[float], None] = time.sleep,
                    rng: random.Random | None = None, clock: Callable[[], float] = time.monotonic):
    rng = rng or random.Random()
    start = clock()
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except ConnectorError as e:
            if not e.retryable or attempt >= policy.max_attempts:
                raise
            if e.retry_after is not None:
                if e.retry_after > policy.max_delay:  # do not park a worker for minutes; surface it instead
                    raise
                delay = e.retry_after
            else:
                delay = min(policy.max_delay, policy.base_delay * 2 ** (attempt - 1)) * (1 + policy.jitter * rng.random())
            if clock() - start + delay > policy.deadline_s:
                raise
            stats.retries += 1
            stats.waited_s += delay
            sleeper(delay)


class TokenBucket:
    def __init__(self, rate_per_s: float, burst: int, *, clock: Callable[[], float] = time.monotonic, sleeper: Callable[[float], None] = time.sleep):
        if rate_per_s <= 0 or burst < 1:
            raise ValueError("rate must be positive and burst at least 1")
        self.rate, self.burst, self.clock, self.sleeper = rate_per_s, float(burst), clock, sleeper
        self.tokens, self.last = float(burst), clock()

    def acquire(self) -> float:
        """Blocks (via sleeper) until a token is available. Returns the seconds waited."""
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        waited = 0.0
        if self.tokens < 1:
            waited = (1 - self.tokens) / self.rate
            self.sleeper(waited)
            self.last = self.clock()
            self.tokens = 1.0
        self.tokens -= 1
        return waited
