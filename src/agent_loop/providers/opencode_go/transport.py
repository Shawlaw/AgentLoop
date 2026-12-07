"""Broker-mediated egress with exact-origin, TLS, size and deadline enforcement.

Threat boundary
---------------
The adapter has no network stack and no API key.  It can only hand a
**pre-validated** :class:`BrokerRequest` to an injected broker adapter
(:class:`EgressClient`).  This module is the last local checkpoint before that
handoff and enforces, in order:

1. the pin is verified (fail-closed for any ``UNVERIFIED`` pin);
2. the request is re-validated: its header mapping must still be an immutable
   allowlisted mapping and its session a validated :class:`SessionId`;
3. the request origin is exactly allowlisted **and** uses ``https``;
4. the request body/header/session size stays inside the pin limit;
5. the pin's connect limit and a total deadline are bound through the egress
   call, and an expired deadline refuses egress (and later responses);
6. the broker result has a strict shape (status, lowercase header mapping,
   bytes body) with a bounded header count;
7. the response header **and** body bytes together stay inside the pin limit;
8. any ``3xx`` redirect is refused instead of followed;
9. unknown broker exceptions are converted to stable reasons; timeouts stay
   ``POSSIBLY_BILLED_TIMEOUT`` and are never retried here.

Request headers are immutable (``MappingProxyType``) and constructed from an
allowlist; the session header is **derived at handoff** from the separately
validated :class:`SessionId`, so a caller-supplied header cannot override it.
Callers cannot inject a URL: :class:`BrokerRequest` accepts an origin from the
pin, a relative path (never a URL) and a fixed method allowlist.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Final, Protocol
from urllib.parse import unquote, urlsplit

from .config import ProviderPin
from .errors import (
    ConfigInvalid,
    DeadlineExceeded,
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
from .session import SESSION_HEADER, SessionId

ALLOWED_METHODS: Final = frozenset({"GET", "POST"})
REQUEST_HEADER_ALLOWLIST: Final = frozenset({"content-type", "user-agent"})
MAX_PATH_CHARS: Final = 2048
MAX_ORIGIN_CHARS: Final = 512
MAX_HEADER_VALUE_CHARS: Final = 4096
MAX_HEADER_NAME_CHARS: Final = 128
MAX_RESPONSE_HEADERS: Final = 64

_REDIRECT_STATUS_MIN: Final = 300
_REDIRECT_STATUS_MAX: Final = 399

_HEADER_NAME_RE: Final = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")
_CREDENTIAL_HEADERS: Final = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie"}
)
# RFC 3986 ``path-abempty`` limited to absolute paths (no query/fragment).
_PATH_RE: Final = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$")
_PERCENT_ESCAPE_RE: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")
_AMBIGUOUS_ESCAPE_RE: Final = re.compile(r"%[0-9A-Fa-f]{2}")


def _is_printable(text: str) -> bool:
    """True only for printable ASCII (origin/path/header octets are ASCII)."""

    for char in text:
        if not 0x20 <= ord(char) <= 0x7E:
            return False
    return True


def _now_utc(clock: object) -> datetime:
    try:
        now = clock()  # type: ignore[operator]
    except Exception:
        raise ConfigInvalid("clock.invalid") from None
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ConfigInvalid("clock.invalid")
    return now.astimezone(timezone.utc)


def _system_clock() -> datetime:
    return datetime.now(timezone.utc)


def is_json_content_type(value: object) -> bool:
    """Return True only for ``application/json`` with permitted parameters.

    The media type essence must match exactly (``application/json``); look-alike
    types such as ``application/json-patch+json`` or ``application/jsonx`` are
    rejected.  The only parameter accepted is ``charset=utf-8``.
    """

    if not isinstance(value, str):
        return False
    parts = value.split(";")
    essence = parts[0].strip().lower()
    if essence != "application/json":
        return False
    for raw_parameter in parts[1:]:
        parameter = raw_parameter.strip()
        if not parameter or "=" not in parameter:
            return False
        name, _, raw_value = parameter.partition("=")
        name = name.strip().lower()
        parameter_value = raw_value.strip().strip('"').strip("'").lower()
        if name != "charset" or parameter_value != "utf-8":
            return False
    return True


def _validate_origin(origin: object) -> str:
    if not isinstance(origin, str) or not 1 <= len(origin) <= MAX_ORIGIN_CHARS:
        raise ConfigInvalid("request.origin:type")
    if not _is_printable(origin) or " " in origin:
        raise ConfigInvalid("request.origin:charset")
    try:
        parts = urlsplit(origin)
    except ValueError:
        raise ConfigInvalid("request.origin:shape") from None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ConfigInvalid("request.origin:shape")
    if parts.path or parts.query or parts.fragment or "@" in parts.netloc:
        raise ConfigInvalid("request.origin:shape")
    return origin


def _validate_method(method: object) -> str:
    if not isinstance(method, str):
        raise ConfigInvalid("request.method:type")
    upper = method.upper()
    if upper not in ALLOWED_METHODS:
        raise ConfigInvalid("request.method:value")
    return upper


def _validate_path(path: object) -> str:
    if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH_CHARS:
        raise ConfigInvalid("request.path:type")
    if not path.startswith("/") or path.startswith("//"):
        raise ConfigInvalid("request.path:absolute")
    if not _PATH_RE.fullmatch(path) or _PERCENT_ESCAPE_RE.search(path):
        raise ConfigInvalid("request.path:shape")
    for segment in path.split("/"):
        if segment in {".", ".."}:
            raise ConfigInvalid("request.path:dot_segment")
    for match in _AMBIGUOUS_ESCAPE_RE.finditer(path):
        decoded = unquote(match.group(0))
        if (
            decoded in {"/", "\\", ".", "%", "\x00"}
            or not decoded.isascii()
            or decoded < " "
        ):
            raise ConfigInvalid("request.path:encoded_separator")
    return path


def _validate_body(body: object) -> bytes:
    if isinstance(body, bytearray):
        body = bytes(body)
    if not isinstance(body, bytes):
        raise ConfigInvalid("request.body:type")
    return body


def _revalidate_request(request: BrokerRequest) -> None:
    """Defence-in-depth re-validation of the whole request at broker handoff.

    A frozen dataclass plus ``MappingProxyType`` prevents ordinary mutation;
    ``object.__setattr__`` can still replace fields, so the transport repeats
    every structural check before egress.
    """

    _validate_origin(request.origin)
    _validate_method(request.method)
    _validate_path(request.path)
    _validate_body(request.body)
    if not isinstance(request.session, SessionId):
        raise HeaderForbidden("session.invalid")


def _normalize_headers(headers: object) -> dict[str, str]:
    """Validate header shape, lowercase names, reject case-collisions and credentials."""

    if not isinstance(headers, Mapping):
        raise ConfigInvalid("headers:type")
    normalized: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ConfigInvalid("headers:types")
        name = raw_name.lower()
        if not _HEADER_NAME_RE.fullmatch(name) or len(name) > MAX_HEADER_NAME_CHARS:
            raise ConfigInvalid("headers:name_shape")
        if len(raw_value) > MAX_HEADER_VALUE_CHARS:
            raise ConfigInvalid("headers:length")
        if not _is_printable(raw_value):
            raise ConfigInvalid("headers:value_charset")
        if name in normalized:
            raise ConfigInvalid("headers:duplicate")
        if name in _CREDENTIAL_HEADERS:
            raise HeaderForbidden("header.credential")
        normalized[name] = raw_value
    return normalized


def _validate_request_headers(request: BrokerRequest) -> None:
    """Handoff allowlist check; called again by the transport before egress."""

    headers = request.headers
    if not isinstance(headers, Mapping):
        raise HeaderForbidden("header.mapping")
    for name in headers:
        if not isinstance(name, str):
            raise HeaderForbidden("header.name_type")
        if name == SESSION_HEADER:
            # The session header is derived from ``request.session`` at handoff;
            # a header supplied by the caller is never honoured.
            raise HeaderForbidden("header.session")
        if name not in REQUEST_HEADER_ALLOWLIST:
            raise HeaderForbidden("header.not_allowed")
    if not isinstance(request.session, SessionId):
        raise HeaderForbidden("session.invalid")
    content_type = headers.get("content-type")
    if content_type is None:
        if request.method == "POST":
            raise ConfigInvalid("request.content_type")
    elif not is_json_content_type(content_type):
        raise ConfigInvalid("request.content_type")


@dataclass(frozen=True, slots=True)
class BrokerRequest:
    """A pre-validated request to be forwarded by the broker.

    ``path`` is relative (``/...``) and must not be a URL, contain a
    backslash, query/fragment, whitespace, control characters, dot segments or
    percent-escapes that could decode to a separator/dot.  ``headers`` is an
    immutable allowlisted mapping; the session travels separately as a
    validated :class:`SessionId` and its header is constructed at handoff.
    """

    origin: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes
    session: SessionId | None = None

    def __post_init__(self) -> None:
        origin = _validate_origin(self.origin)
        method = _validate_method(self.method)
        path = _validate_path(self.path)
        object.__setattr__(self, "origin", origin)
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "path", path)

        headers = _normalize_headers(self.headers)
        for name in headers:
            if name == SESSION_HEADER:
                raise HeaderForbidden("header.session")
            if name not in REQUEST_HEADER_ALLOWLIST:
                raise HeaderForbidden("header.not_allowed")
        if "content-type" in headers and not is_json_content_type(headers["content-type"]):
            raise ConfigInvalid("request.content_type")
        if method == "POST" and "content-type" not in headers:
            raise ConfigInvalid("request.content_type")
        object.__setattr__(self, "headers", MappingProxyType(headers))

        object.__setattr__(self, "body", _validate_body(self.body))

        if self.session is None:
            raise ConfigInvalid("request.session_required")
        object.__setattr__(self, "session", SessionId.coerce(self.session))

    def __repr__(self) -> str:
        # Metadata only: never header values, bodies or session identifiers.
        return (
            "BrokerRequest("
            f"method={self.method},"
            f"origin={self.origin},"
            f"path={self.path},"
            f"headers={len(self.headers)},"
            f"body_bytes={len(self.body)}"
            ")"
        )


@dataclass(frozen=True, slots=True)
class BrokerResponse:
    """A strict, normalized broker response.

    The broker adapter must reject or redact the provider credential before
    handing a response to this package (A04 obligation); this package never
    sees a key and its ``repr`` is metadata-only.
    """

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
        object.__setattr__(self, "headers", MappingProxyType(headers))
        body = self.body
        if isinstance(body, bytearray):
            body = bytes(body)
        if not isinstance(body, bytes):
            raise ConfigInvalid("response.body:type")
        object.__setattr__(self, "body", body)

    def header(self, name: str) -> str | None:
        """Case-insensitive single header lookup; headers are stored lowercase."""

        return self.headers.get(name.lower())

    def __repr__(self) -> str:
        # Metadata only: never header values or the body.
        return (
            "BrokerResponse("
            f"status={self.status},"
            f"headers={len(self.headers)},"
            f"body_bytes={len(self.body)}"
            ")"
        )


class Transport(Protocol):
    """Narrow transport surface consumed by the client.

    ``deadline`` is an optional absolute UTC deadline; the broker transport
    enforces it and binds the pin's connect timeout to the egress call.
    """

    def send(
        self, request: BrokerRequest, *, deadline: datetime | None = None
    ) -> BrokerResponse: ...


class EgressClient(Protocol):
    """Minimal broker-adapter interface (A04 owns the real implementation).

    ``send`` performs the actual egress under broker control and returns a
    ``(status, headers, body)`` tuple.  It must not follow redirects, must
    honour ``connect_timeout_s`` and the absolute ``deadline``, and must reject
    or redact the provider credential before returning a response.
    """

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        connect_timeout_s: float,
        deadline: datetime,
    ) -> tuple[int, Mapping[str, str], bytes]: ...


def request_size(request: BrokerRequest) -> int:
    """Conservative wire-size estimate including the derived session header."""

    header_bytes = sum(
        len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        for name, value in request.headers.items()
    )
    session_bytes = 0
    if isinstance(request.session, SessionId):
        session_bytes = len(SESSION_HEADER) + len(request.session.value) + 4
    return (
        len(request.body)
        + header_bytes
        + session_bytes
        + len(request.method.encode("utf-8"))
        + len(request.path.encode("utf-8"))
        + len(request.origin.encode("utf-8"))
    )


def response_size(response: BrokerResponse) -> int:
    """Aggregate response budget: header bytes plus body bytes."""

    header_bytes = sum(
        len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        for name, value in response.headers.items()
    )
    return header_bytes + len(response.body) + 12  # status line / framing overhead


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

    def __init__(
        self,
        pin: ProviderPin,
        egress: EgressClient,
        clock: object | None = None,
    ) -> None:
        if not isinstance(pin, ProviderPin):
            raise ConfigInvalid("transport.pin_type")
        if not callable(getattr(egress, "send", None)):
            raise ConfigInvalid("transport.egress_type")
        if clock is None:
            clock = _system_clock
        if not callable(clock):
            raise ConfigInvalid("transport.clock_type")
        self._pin = pin
        self._egress = egress
        self._clock = clock

    def __repr__(self) -> str:
        return f"BrokerTransport(origins={len(self._pin.allowed_origins)})"

    def send(
        self, request: BrokerRequest, *, deadline: datetime | None = None
    ) -> BrokerResponse:
        self._pin.require_verified()
        if not isinstance(request, BrokerRequest):
            raise ConfigInvalid("transport.request_type")
        _revalidate_request(request)
        _validate_request_headers(request)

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

        effective_deadline = self._deadline(deadline)
        if _now_utc(self._clock) >= effective_deadline:
            raise DeadlineExceeded("request.deadline")

        handoff_headers = dict(request.headers)
        handoff_headers[SESSION_HEADER] = request.session.value
        try:
            raw = self._egress.send(
                request.origin,
                request.method,
                request.path,
                handoff_headers,
                request.body,
                connect_timeout_s=self._pin.connect_timeout_s,
                deadline=effective_deadline,
            )
        except TransportTimeout:
            raise
        except TimeoutError:
            raise TransportTimeout("egress.timeout") from None
        except ProviderError:
            raise
        except Exception:
            raise ProtocolViolation("egress.error") from None

        status, headers, body = _coerce_egress_result(raw)
        if len(headers) > MAX_RESPONSE_HEADERS:
            raise ProtocolViolation("response.headers:count")
        if len(body) > self._pin.max_response_bytes:
            raise ResponseTooLarge("response.size")
        try:
            response = BrokerResponse(status=status, headers=headers, body=body)
        except ProviderError as exc:
            raise ProtocolViolation(f"response.{exc.detail}") from None

        if response_size(response) > self._pin.max_response_bytes:
            raise ResponseTooLarge("response.size")
        if _now_utc(self._clock) > effective_deadline:
            raise DeadlineExceeded("response.deadline")
        if _REDIRECT_STATUS_MIN <= response.status <= _REDIRECT_STATUS_MAX:
            raise RedirectRefused("status:redirect")
        return response

    def _deadline(self, deadline: datetime | None) -> datetime:
        if deadline is None:
            return _now_utc(self._clock) + timedelta(seconds=self._pin.max_total_s)
        if not isinstance(deadline, datetime):
            raise ConfigInvalid("deadline:type")
        if deadline.tzinfo is None or deadline.utcoffset() is None:
            raise ConfigInvalid("deadline:naive")
        return deadline.astimezone(timezone.utc)


class MockTransport:
    """Deterministic transport for tests: replays scripted outcomes.

    Each outcome is either a :class:`BrokerResponse` or an exception instance
    to raise.  Every request and deadline is recorded so tests can assert
    exactly what (and how often) the adapter forwarded.
    """

    def __init__(self, outcomes: Iterable[BrokerResponse | BaseException]) -> None:
        self._outcomes: list[BrokerResponse | BaseException] = list(outcomes)
        self.requests: list[BrokerRequest] = []
        self.deadlines: list[datetime | None] = []

    def send(
        self, request: BrokerRequest, *, deadline: datetime | None = None
    ) -> BrokerResponse:
        self.requests.append(request)
        self.deadlines.append(deadline)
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
    "REQUEST_HEADER_ALLOWLIST",
    "MAX_RESPONSE_HEADERS",
    "BrokerRequest",
    "BrokerResponse",
    "Transport",
    "EgressClient",
    "BrokerTransport",
    "MockTransport",
    "is_json_content_type",
    "request_size",
    "response_size",
]
