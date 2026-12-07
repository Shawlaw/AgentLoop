"""Broker-mediated egress with exact-origin, TLS and size enforcement.

Threat boundary
---------------
The adapter has no network stack and no API key.  It can only hand a
**pre-validated** :class:`BrokerRequest` to an injected broker adapter
(:class:`EgressClient`).  This module is the last local checkpoint before
that handoff and enforces, in order:

1. the pin is verified (fail-closed for any ``UNVERIFIED`` pin);
2. the request origin is exactly allowlisted **and** uses ``https``;
3. the request body/header size stays inside the pin limit;
4. the broker result has a strict shape (status, lowercase header mapping,
   bytes body);
5. responses do not exceed the pin limit;
6. HTTP redirects (any ``3xx``) are refused instead of followed;
7. unknown broker exceptions and timeouts are converted to stable reasons;
   timeouts stay ``POSSIBLY_BILLED_TIMEOUT`` and are never retried here.

Callers cannot inject a URL: :class:`BrokerRequest` accepts an origin from
the pin, a relative path (never a URL) and a fixed method allowlist.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final, Protocol
from urllib.parse import urlsplit

from .config import ProviderPin
from .errors import (
    ConfigInvalid,
    HeaderForbidden,
    OriginNotAllowed,
    ProtocolViolation,
    ProviderError,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    TlsRequired,
    TransportTimeout,
)

ALLOWED_METHODS: Final = frozenset({"GET", "POST"})
MAX_PATH_CHARS: Final = 2048
MAX_ORIGIN_CHARS: Final = 512
MAX_HEADER_VALUE_CHARS: Final = 4096

_HEADER_NAME_RE: Final = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")
_CREDENTIAL_HEADERS: Final = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie"}
)
# RFC 3986 ``path-abempty`` limited to absolute paths (no query/fragment).
_PATH_RE: Final = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$")
_PERCENT_ESCAPE_RE: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")

_REDIRECT_STATUS_MIN: Final = 300
_REDIRECT_STATUS_MAX: Final = 399


def _is_printable(text: str) -> bool:
    """True only for printable ASCII (origin/path/header octets are ASCII)."""

    for char in text:
        if not 0x20 <= ord(char) <= 0x7E:
            return False
    return True


def _normalize_headers(headers: object) -> dict[str, str]:
    """Validate header shape, lowercase names, reject case-collisions and credentials."""

    if not isinstance(headers, Mapping):
        raise ConfigInvalid("headers:type")
    normalized: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ConfigInvalid("headers:types")
        name = raw_name.lower()
        if not _HEADER_NAME_RE.fullmatch(name):
            raise ConfigInvalid("headers:name_shape")
        if len(name) > 128 or len(raw_value) > MAX_HEADER_VALUE_CHARS:
            raise ConfigInvalid("headers:length")
        if not _is_printable(raw_value):
            raise ConfigInvalid("headers:value_charset")
        if name in normalized:
            raise ConfigInvalid("headers:duplicate")
        if name in _CREDENTIAL_HEADERS:
            raise HeaderForbidden("header.credential")
        normalized[name] = raw_value
    return normalized


@dataclass(frozen=True, slots=True)
class BrokerRequest:
    """A pre-validated request to be forwarded by the broker.

    ``path`` is relative (``/...``) and must not be a URL, contain a
    backslash, fragment, whitespace or control characters.
    """

    origin: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.origin, str) or not 1 <= len(self.origin) <= MAX_ORIGIN_CHARS:
            raise ConfigInvalid("request.origin:type")
        if not _is_printable(self.origin) or " " in self.origin:
            raise ConfigInvalid("request.origin:charset")
        try:
            parts = urlsplit(self.origin)
        except ValueError:
            raise ConfigInvalid("request.origin:shape") from None
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ConfigInvalid("request.origin:shape")
        if parts.path or parts.query or parts.fragment or "@" in parts.netloc:
            raise ConfigInvalid("request.origin:shape")

        if not isinstance(self.method, str):
            raise ConfigInvalid("request.method:type")
        method = self.method.upper()
        if method not in ALLOWED_METHODS:
            raise ConfigInvalid("request.method:value")
        object.__setattr__(self, "method", method)

        path = self.path
        if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH_CHARS:
            raise ConfigInvalid("request.path:type")
        if not path.startswith("/") or path.startswith("//"):
            raise ConfigInvalid("request.path:absolute")
        if not _PATH_RE.fullmatch(path) or _PERCENT_ESCAPE_RE.search(path):
            raise ConfigInvalid("request.path:shape")

        headers = _normalize_headers(self.headers)
        object.__setattr__(self, "headers", headers)

        body = self.body
        if isinstance(body, bytearray):
            body = bytes(body)
        if not isinstance(body, bytes):
            raise ConfigInvalid("request.body:type")
        object.__setattr__(self, "body", body)


@dataclass(frozen=True, slots=True)
class BrokerResponse:
    """A strict, normalized broker response."""

    status: int
    headers: Mapping[str, str]
    body: bytes

    def __post_init__(self) -> None:
        status = self.status
        if isinstance(status, bool) or not isinstance(status, int):
            raise ConfigInvalid("response.status:type")
        if not 100 <= status <= 599:
            raise ConfigInvalid("response.status:range")
        headers = _normalize_headers(self.headers)
        object.__setattr__(self, "headers", headers)
        body = self.body
        if isinstance(body, bytearray):
            body = bytes(body)
        if not isinstance(body, bytes):
            raise ConfigInvalid("response.body:type")
        object.__setattr__(self, "body", body)

    def header(self, name: str) -> str | None:
        """Case-insensitive single header lookup; headers are stored lowercase."""

        return self.headers.get(name.lower())


class Transport(Protocol):
    """Narrow transport surface consumed by the client."""

    def send(self, request: BrokerRequest) -> BrokerResponse: ...


class EgressClient(Protocol):
    """Minimal broker-adapter interface (A04 owns the real implementation).

    ``send`` performs the actual egress under broker control and returns a
    ``(status, headers, body)`` tuple.  It must not follow redirects.
    """

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[int, Mapping[str, str], bytes]: ...


def request_size(request: BrokerRequest) -> int:
    """Conservative wire-size estimate used for the request cap."""

    header_bytes = sum(
        len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        for name, value in request.headers.items()
    )
    return (
        len(request.body)
        + header_bytes
        + len(request.method.encode("utf-8"))
        + len(request.path.encode("utf-8"))
        + len(request.origin.encode("utf-8"))
    )


def _coerce_egress_result(raw: object) -> tuple[int, Mapping[str, str], bytes]:
    if not isinstance(raw, (tuple, list)) or len(raw) != 3:
        raise ProtocolViolation("egress.result_shape")
    status, headers, body = raw
    if isinstance(status, bool) or not isinstance(status, int):
        raise ProtocolViolation("egress.status")
    if not isinstance(headers, Mapping):
        raise ProtocolViolation("egress.headers")
    if isinstance(body, bytearray):
        body = bytes(body)
    if not isinstance(body, bytes):
        raise ProtocolViolation("egress.body")
    return status, headers, body


class BrokerTransport:
    """Transport that enforces the pin before delegating to an egress broker."""

    def __init__(self, pin: ProviderPin, egress: EgressClient) -> None:
        if not isinstance(pin, ProviderPin):
            raise ConfigInvalid("transport.pin_type")
        if not callable(getattr(egress, "send", None)):
            raise ConfigInvalid("transport.egress_type")
        self._pin = pin
        self._egress = egress

    def __repr__(self) -> str:
        return f"BrokerTransport(origins={len(self._pin.allowed_origins)})"

    def send(self, request: BrokerRequest) -> BrokerResponse:
        self._pin.require_verified()
        if not isinstance(request, BrokerRequest):
            raise ConfigInvalid("transport.request_type")

        try:
            parts = urlsplit(request.origin)
        except ValueError:
            raise ProtocolViolation("request.origin") from None
        if parts.scheme != "https":
            raise TlsRequired("origin.scheme")
        if request.origin not in self._pin.allowed_origins:
            raise OriginNotAllowed("origin.not_allowed")

        if request_size(request) > self._pin.max_request_bytes:
            raise RequestTooLarge("request.size")

        try:
            raw = self._egress.send(
                request.origin, request.method, request.path, dict(request.headers), request.body
            )
        except TransportTimeout:
            raise
        except TimeoutError:
            raise TransportTimeout("egress.timeout") from None
        except Exception:
            raise ProtocolViolation("egress.error") from None

        status, headers, body = _coerce_egress_result(raw)
        if len(body) > self._pin.max_response_bytes:
            raise ResponseTooLarge("response.size")
        try:
            response = BrokerResponse(status=status, headers=headers, body=body)
        except ProviderError as exc:
            raise ProtocolViolation(f"response.{exc.detail}") from None

        if _REDIRECT_STATUS_MIN <= response.status <= _REDIRECT_STATUS_MAX:
            raise RedirectRefused("status:redirect")
        return response


class MockTransport:
    """Deterministic transport for tests: replays scripted outcomes.

    Each outcome is either a :class:`BrokerResponse` or an exception instance
    to raise.  Every request is recorded in :attr:`requests` so tests can
    assert exactly what (and how often) the adapter forwarded.
    """

    def __init__(self, outcomes: Iterable[BrokerResponse | BaseException]) -> None:
        self._outcomes: list[BrokerResponse | BaseException] = list(outcomes)
        self.requests: list[BrokerRequest] = []

    def send(self, request: BrokerRequest) -> BrokerResponse:
        self.requests.append(request)
        if not self._outcomes:
            raise ProtocolViolation("mock.exhausted")
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def __repr__(self) -> str:
        return f"MockTransport(remaining={len(self._outcomes)}, seen={len(self.requests)})"


__all__ = [
    "ALLOWED_METHODS",
    "BrokerRequest",
    "BrokerResponse",
    "Transport",
    "EgressClient",
    "BrokerTransport",
    "MockTransport",
    "request_size",
]
