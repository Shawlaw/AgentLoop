"""Broker-mediated egress with exact-origin, TLS, size and deadline enforcement.

Threat boundary
---------------
The adapter has no network stack and no API key.  It can only hand a
**pre-validated** :class:`BrokerRequest` to an injected broker adapter
(:class:`EgressClient`).  This module is the last local checkpoint before that
handoff and enforces, in order:

1. the pin is verified (fail-closed for any ``UNVERIFIED`` pin);
2. the request is re-validated into an immutable *snapshot*: origin, method,
   path, body, every header **value** and the session's underlying string are
   checked again, so a replacement mapping or a mutated ``SessionId`` cannot
   reach the broker;
3. the snapshot origin is exactly allowlisted **and** uses ``https``;
4. the snapshot size (headers + derived session header + body) stays inside
   the pin limit;
5. the pin's connect limit and the **earlier** of the caller deadline and the
   pin-derived deadline are bound through the egress call;
6. the broker result has a strict shape, a bounded header count and an
   aggregate header+body budget;
7. an expired deadline refuses the response, and any ``3xx`` redirect is
   refused instead of followed;
8. unknown broker exceptions become stable reasons; timeouts stay
   ``POSSIBLY_BILLED_TIMEOUT`` and are never retried here.

The session header is derived from the validated ``SessionId`` and injected
into the snapshot handed to egress; the request record itself never contains
it.  ``repr`` output is metadata-only.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Final, Protocol
from urllib.parse import unquote, urlsplit

from ._headers import MAX_HEADER_NAME_CHARS, MAX_HEADER_VALUE_CHARS, MAX_RESPONSE_HEADERS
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
    _translate_dependency_error,
)
from .session import SESSION_HEADER, SessionId

ALLOWED_METHODS: Final = frozenset({"GET", "POST"})
REQUEST_HEADER_ALLOWLIST: Final = frozenset({"content-type", "user-agent"})
MAX_REQUEST_HEADERS: Final = len(REQUEST_HEADER_ALLOWLIST)
MAX_PATH_CHARS: Final = 2048
MAX_ORIGIN_CHARS: Final = 512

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
#: Percent-decoded bytes that may not appear: separators/delimiters that could
#: change segment or query/fragment structure after one decode, double-encoding
#: markers, and all non-printable values (including DEL).
_FORBIDDEN_DECODED: Final = frozenset({"/", "\\", ".", "%", "?", "#", "\x00"})

_CHARSET_PARAM_RE: Final = re.compile(r'^charset\s*=\s*(?:"([^"\\]*)"|([^\s";]+))$', re.IGNORECASE)


def _is_printable(text: str) -> bool:
    """True only for printable ASCII (origin/header octets are ASCII)."""

    for char in text:
        if not 0x20 <= ord(char) <= 0x7E:
            return False
    return True


def _now_utc(clock: object) -> datetime:
    try:
        now = clock()  # type: ignore[operator]
    except Exception:
        raise ConfigInvalid("clock.invalid") from None
    try:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ConfigInvalid("clock.invalid")
        return now.astimezone(timezone.utc)
    except (OverflowError, TypeError, ValueError):
        raise ConfigInvalid("clock.invalid") from None


def _system_clock() -> datetime:
    return datetime.now(timezone.utc)


def is_json_content_type(value: object) -> bool:
    """Return True only for an exact ``application/json`` media type.

    Permitted parameters: none, or exactly one well-formed ``charset=utf-8``
    (quoted or unquoted).  Look-alike essences, duplicate parameters,
    unbalanced quoting and any other parameter are rejected.
    """

    if not isinstance(value, str):
        return False
    parts = value.split(";")
    essence = parts[0].strip().lower()
    if essence != "application/json":
        return False
    parameters = [parameter for parameter in parts[1:]]
    if not parameters:
        return True
    if len(parameters) != 1:
        return False
    parameter = parameters[0].strip()
    if not parameter:
        return False
    match = _CHARSET_PARAM_RE.fullmatch(parameter)
    if match is None:
        return False
    charset = match.group(1) if match.group(1) is not None else match.group(2)
    return charset.lower() == "utf-8"


def _normalize_request_headers(headers: object) -> dict[str, str]:
    """Bounded request-header normalization (R4/A01-R3-08).

    Rejects oversized mappings from ``len()`` and rejects each entry as soon
    as its name is not allowlisted, *before* copying/validating the rest of a
    hostile replacement mapping.  Only the two allowlisted request headers are
    ever accumulated, and the session header is never accepted from a caller.
    """

    if not isinstance(headers, Mapping):
        raise ConfigInvalid("headers:type")
    try:
        count = len(headers)
    except TypeError:
        raise ConfigInvalid("headers:type") from None
    if count > MAX_REQUEST_HEADERS:
        raise ConfigInvalid("headers:count")
    normalized: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ConfigInvalid("headers:types")
        # Bound the raw name *before* lower()/regex allocate or scan it.
        if len(raw_name) > MAX_HEADER_NAME_CHARS:
            raise ConfigInvalid("headers:name_length")
        name = raw_name.lower()
        if not _HEADER_NAME_RE.fullmatch(name):
            raise ConfigInvalid("headers:name_shape")
        if name == SESSION_HEADER:
            # Derived from the validated session at handoff, never caller-supplied.
            raise HeaderForbidden("header.session")
        if name not in REQUEST_HEADER_ALLOWLIST:
            raise HeaderForbidden("header.not_allowed")
        if len(raw_value) > MAX_HEADER_VALUE_CHARS:
            raise ConfigInvalid("headers:length")
        if not _is_printable(raw_value):
            raise ConfigInvalid("headers:value_charset")
        if name in normalized:
            raise ConfigInvalid("headers:duplicate")
        normalized[name] = raw_value
    return normalized


def _normalize_headers(headers: object) -> dict[str, str]:
    """Normalize bounded response headers and reject case-collisions and credentials."""

    if not isinstance(headers, Mapping):
        raise ConfigInvalid("headers:type")
    if len(headers) > MAX_RESPONSE_HEADERS:
        raise ConfigInvalid("headers:count")
    normalized: dict[str, str] = {}
    for index, item in enumerate(headers.items()):
        if index >= MAX_RESPONSE_HEADERS:
            raise ConfigInvalid("headers:count")
        raw_name, raw_value = item
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ConfigInvalid("headers:types")
        # Bound the raw name *before* lower()/regex allocate or scan it.
        if len(raw_name) > MAX_HEADER_NAME_CHARS:
            raise ConfigInvalid("headers:name_length")
        name = raw_name.lower()
        if not _HEADER_NAME_RE.fullmatch(name):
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
        if decoded in _FORBIDDEN_DECODED:
            raise ConfigInvalid("request.path:encoded_separator")
        if not decoded or not 0x20 <= ord(decoded) <= 0x7E:
            raise ConfigInvalid("request.path:encoded_separator")
        if not decoded.isascii():
            raise ConfigInvalid("request.path:encoded_separator")
    return path


def _validate_body(body: object) -> bytes:
    if isinstance(body, bytearray):
        body = bytes(body)
    if not isinstance(body, bytes):
        raise ConfigInvalid("request.body:type")
    return body


def _validate_session(session: object) -> SessionId:
    """Revalidate the session object *and* its underlying string value."""

    if not isinstance(session, SessionId):
        raise HeaderForbidden("session.invalid")
    value = getattr(session, "value", None)
    if not isinstance(value, str):
        raise HeaderForbidden("session.invalid")
    try:
        return SessionId(value)
    except ConfigInvalid:
        raise HeaderForbidden("session.invalid") from None


def _validate_handoff_headers(headers: object, method: str) -> dict[str, str]:
    """Revalidate every header value and enforce the handoff allowlist (bounded)."""

    normalized = _normalize_request_headers(headers)
    content_type = normalized.get("content-type")
    if content_type is None:
        if method == "POST":
            raise ConfigInvalid("request.content_type")
    elif not is_json_content_type(content_type):
        raise ConfigInvalid("request.content_type")
    return normalized


def _request_size(
    origin: str,
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes,
    session: SessionId | None,
) -> int:
    header_bytes = sum(
        len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        for name, value in headers.items()
    )
    session_bytes = 0
    if isinstance(session, SessionId) and isinstance(session.value, str):
        session_bytes = len(SESSION_HEADER) + len(session.value) + 4
    return (
        len(body)
        + header_bytes
        + session_bytes
        + len(method.encode("utf-8"))
        + len(path.encode("utf-8"))
        + len(origin.encode("utf-8"))
    )


@dataclass(frozen=True, slots=True)
class _RequestSnapshot:
    """Immutable, fully revalidated fields that are actually forwarded."""

    origin: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes
    session: SessionId
    connect_timeout_s: float
    deadline: datetime


@dataclass(frozen=True, slots=True)
class BrokerRequest:
    """A pre-validated request to be forwarded by the broker.

    ``path`` is relative (``/...``) and must not be a URL, contain a
    backslash, query/fragment, whitespace, control characters (including
    encoded DEL), dot segments or percent-escapes that could decode to a
    separator/delimiter/dot.  ``headers`` is an immutable allowlisted mapping;
    the session travels separately as a validated :class:`SessionId` and its
    header is constructed at handoff.
    """

    origin: str
    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes
    session: SessionId | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "origin", _validate_origin(self.origin))
        method = _validate_method(self.method)
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "path", _validate_path(self.path))

        headers = _normalize_request_headers(self.headers)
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
    enforces the earlier of it and its pin-derived deadline and binds the
    pin's connect timeout to the egress call.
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

    session = request.session if isinstance(request.session, SessionId) else None
    return _request_size(
        request.origin, request.method, request.path, dict(request.headers), request.body, session
    )


def response_size(response: BrokerResponse) -> int:
    """Aggregate response budget: header bytes plus body bytes."""

    header_bytes = sum(
        len(name.encode("utf-8")) + len(value.encode("utf-8")) + 4
        for name, value in response.headers.items()
    )
    return header_bytes + len(response.body) + 12  # status line / framing overhead


def _validate_egress_result(raw: object) -> tuple[int, Mapping[str, str], bytes | bytearray]:
    if not isinstance(raw, (tuple, list)) or len(raw) != 3:
        raise ProtocolViolation("egress.result_shape")
    status, headers, body = raw
    if isinstance(status, bool) or not isinstance(status, int):
        raise ProtocolViolation("egress.status")
    if not isinstance(headers, Mapping):
        raise ProtocolViolation("egress.headers")
    if not isinstance(body, (bytes, bytearray)):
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
        snapshot = self._snapshot(request, deadline)
        if _now_utc(self._clock) >= snapshot.deadline:
            raise DeadlineExceeded("request.deadline")

        handoff_headers = dict(snapshot.headers)
        handoff_headers[SESSION_HEADER] = snapshot.session.value
        try:
            raw = self._egress.send(
                snapshot.origin,
                snapshot.method,
                snapshot.path,
                MappingProxyType(handoff_headers),
                snapshot.body,
                connect_timeout_s=snapshot.connect_timeout_s,
                deadline=snapshot.deadline,
            )
        except Exception as exc:
            error = _translate_dependency_error(exc, "egress", timeout_type=TransportTimeout)
        else:
            return self._validate_response(raw, snapshot.deadline)
        # Raise outside the handler so the broker's exception is not chained.
        raise error from None

    # -- internals ---------------------------------------------------------

    def _validate_response(self, raw: object, deadline: datetime) -> BrokerResponse:
        status, headers, body = _validate_egress_result(raw)
        if len(headers) > MAX_RESPONSE_HEADERS:
            raise ProtocolViolation("response.headers:count")
        body_bytes = bytearray.__len__(body) if isinstance(body, bytearray) else len(body)
        if body_bytes > self._pin.max_response_bytes:
            raise ResponseTooLarge("response.size")
        if isinstance(body, bytearray):
            body = bytes(body)
        try:
            response = BrokerResponse(status=status, headers=headers, body=body)
        except ProviderError as exc:
            raise ProtocolViolation(f"response.{exc.detail}") from None

        if response_size(response) > self._pin.max_response_bytes:
            raise ResponseTooLarge("response.size")
        if _now_utc(self._clock) >= deadline:
            raise DeadlineExceeded("response.deadline")
        if _REDIRECT_STATUS_MIN <= response.status <= _REDIRECT_STATUS_MAX:
            raise RedirectRefused("status:redirect")
        return response

    def _snapshot(self, request: BrokerRequest, deadline: datetime | None) -> _RequestSnapshot:
        origin = _validate_origin(request.origin)
        try:
            parts = urlsplit(origin)
        except ValueError:
            raise ProtocolViolation("request.origin") from None
        if parts.scheme != "https":
            raise TlsRequired("origin.scheme")
        if origin not in self._pin.allowed_origins:
            raise OriginNotAllowed("origin.not_allowed")

        method = _validate_method(request.method)
        path = _validate_path(request.path)
        body = _validate_body(request.body)
        session = _validate_session(request.session)
        headers = _validate_handoff_headers(request.headers, method)

        size = _request_size(origin, method, path, headers, body, session)
        if size > self._pin.max_request_bytes:
            raise RequestTooLarge("request.size")

        return _RequestSnapshot(
            origin=origin,
            method=method,
            path=path,
            headers=MappingProxyType(headers),
            body=body,
            session=session,
            connect_timeout_s=self._pin.connect_timeout_s,
            deadline=self._deadline(deadline),
        )

    def _deadline(self, deadline: datetime | None) -> datetime:
        try:
            derived = _now_utc(self._clock) + timedelta(seconds=self._pin.max_total_s)
        except (OverflowError, ValueError):
            # An injected clock near datetime.max cannot produce a representable
            # deadline; fail closed instead of raising a raw OverflowError.
            raise DeadlineExceeded("request.deadline") from None
        if deadline is None:
            return derived
        if not isinstance(deadline, datetime):
            raise ConfigInvalid("deadline:type")
        try:
            if deadline.tzinfo is None or deadline.utcoffset() is None:
                raise ConfigInvalid("deadline:naive")
            supplied = deadline.astimezone(timezone.utc)
        except (OverflowError, TypeError, ValueError):
            raise ConfigInvalid("deadline:range") from None
        return min(supplied, derived)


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
    "MAX_REQUEST_HEADERS",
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
