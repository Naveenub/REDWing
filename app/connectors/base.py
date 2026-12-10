from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol


class ErrorKind(str, Enum):
    AUTH = "auth"
    RATE_LIMITED = "rate_limited"
    TRANSIENT = "transient"
    BAD_REQUEST = "bad_request"
    SCHEMA = "schema"
    CONFIG = "config"


class ConnectorError(Exception):
    def __init__(self, kind: ErrorKind, message: str, *, retry_after: float | None = None, status: int | None = None):
        super().__init__(message)
        self.kind, self.retry_after, self.status = kind, retry_after, status

    @property
    def retryable(self) -> bool:
        return self.kind in (ErrorKind.RATE_LIMITED, ErrorKind.TRANSIENT)


class SchemaError(ConnectorError):
    """One event (or page) does not match the documented vendor schema."""

    def __init__(self, message: str):
        super().__init__(ErrorKind.SCHEMA, message)


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    params: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    body: bytes | None = None
    cursor: str | None = None  # the logical position this request asks for (used by fixture replay)


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # lower-case keys
    body: bytes


@dataclass
class Page:
    events: list[dict]
    next_cursor: str | None


@dataclass
class NormalizedEvent:
    source_event_id: str
    event_type: str
    affected_entity: str
    event_ts: dt.datetime  # timezone-aware UTC
    summary: str
    alert: bool = False
    severity_hint: str | None = None
    mitre_technique: str | None = None
    attack_phase: str | None = None
    fields: dict = field(default_factory=dict)


class Transport(Protocol):
    def send(self, req: Request) -> Response: ...


class Adapter(ABC):
    """One vendor integration. `live_supported` is False unless a real HTTP path is implemented."""

    name: str
    kind: str  # siem | edr | cloud | identity | container | ticketing
    domain: str | None  # detection-engineering domain, None when the source spans several
    source_system: str
    live_supported: bool = False
    auth_scheme: str = ""  # e.g. "SSWS", "ApiKey"; empty when live mode is unsupported
    schema_note: str = ""
    fixture_file: str = ""

    @abstractmethod
    def build_request(self, settings: dict, cursor: str | None, watermark: str | None) -> Request: ...

    @abstractmethod
    def parse_response(self, resp: Response) -> Page: ...

    @abstractmethod
    def encode_fixture_page(self, events: list[dict], next_cursor: str | None) -> Response:
        """Wrap fixture events in this vendor's page envelope so parse_response runs on the same code path as live."""

    @abstractmethod
    def normalize(self, raw: dict) -> NormalizedEvent: ...
