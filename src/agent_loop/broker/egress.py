"""Target validation and the single egress transport for the broker (A04).

Threat boundary
---------------
The broker is the only component allowed to talk to a model provider, and it
talks to exactly one class of destination: an exact https origin from
:class:`~agent_loop.broker.policy.BrokerPolicy`, on an allowlisted method and a
path that passed the single strict grammar in :mod:`agent_loop.broker.wire`.
Callers never supply a URL, a host, a scheme or a redirect target, and they may
not supply HTTP authority/framing headers either: ``Host``, ``Content-Length``
and ``Transfer-Encoding`` are derived solely from the validated target and the
request body.

Transport guarantees:

* :class:`HttpEgressClient` holds its validated policy and enforces the exact
  target, the caller header grammar, the transport-owned header prohibition and
  the request byte ceiling **itself** before any connection is opened;
* production TLS is explicit: :class:`TransportAttestation` reports
  ``mode="tls"`` with internal context ownership and verification, and the
  broker refuses construction unless it receives that attestation (or an
  explicitly opted-in mock attestation).  The client context is created without
  ``ssl.create_default_context`` (which honours ``SSLKEYLOGFILE`` and would write
  TLS session keys while certificate checks still pass); key logging is forced
  off at construction and rejected again at every open;
* cancellation is **per send**: overlapping requests never share ownership.
  A timed-out phase closes its registered connection and any unclaimed result.
  Workers dispose of results returned after cancellation, and established HTTP
  connections have implicit reconnect disabled;
* one absolute monotonic deadline is enforced *inside* each blocking phase:
  connection establishment (including DNS and TLS handshake), the request write
  and response-header parsing run under a deadline watchdog that cancels the
  owned connection, while body reads (counted and chunked alike) use
  ``read1`` with a per-read socket timeout derived from the same deadline and a
  check between every underlying read.  The deadline is checked again after the
  final (empty) read;
* provider framing is classified exactly once (:class:`ResponseFraming`) and the
  body reader consumes that classification: content-length bodies are counted and
  compared byte-for-byte, chunked bodies are parsed by this module with strict
  chunk-size, chunk-data and trailer grammar (no delegating to the stdlib trailer
  reader, no unsupported extensions, no forbidden trailer fields);
* provider informational responses are rejected before the stdlib can skip
  their headers. Final header parser defects are rejected before framing
  classification;
* refusals are sanitised: parser/transport failures are mapped to stable reasons
  without keeping raw provider text in the exception chain;
* the whole 300-399 redirect class is refused, bodies respect the byte ceiling,
  the connection and its socket are always closed.

Real provider egress with a real key is BLOCKED (no owner credential or
authorization).  See ``README.md``.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import string
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit

from .errors import BrokerReason, Refused
from .policy import ALLOWED_METHODS, BrokerPolicy, RouteRule, caller_origin
from .wire import (
    TRANSPORT_OWNED_HEADERS,
    ResponseFraming,
    reject_transport_owned_headers,
    validate_path,
    validate_response_framing,
    validate_response_headers,
    validate_transport_headers,
)

#: Default response ceiling; the broker/client derive this from the policy.
DEFAULT_MAX_RESPONSE_BYTES = 8 << 20

#: Read granularity for the deadline-checked body loop.
READ_CHUNK_BYTES = 64 << 10

#: Ceilings used by the authoritative chunked body parser.
MAX_CHUNK_LINE_BYTES = 1024
MAX_TRAILER_LINE_BYTES = 1024
MAX_TRAILER_LINES = 16
MAX_TRAILER_BYTES = 8192

#: Trailer fields that would change framing, routing or credentials.
FORBIDDEN_TRAILER_HEADERS: frozenset[str] = TRANSPORT_OWNED_HEADERS | frozenset(
    {"content-encoding", "content-type", "expect", "trailer"}
)

LOOPBACK_HOST = "127.0.0.1"

_TOKEN = frozenset(string.ascii_lowercase + string.digits + "!#$%&'*+-.^_`|~")
_TOKEN_BYTES = frozenset(ord(character) for character in _TOKEN)
_PRINTABLE = frozenset(chr(code) for code in range(0x20, 0x7F))


def is_redirect(status: object) -> bool:
    """True for the complete 300-399 redirect class (never followed)."""

    return isinstance(status, int) and not isinstance(status, bool) and 300 <= status <= 399


@dataclass(frozen=True, slots=True)
class EgressConfig:
    """Transport budget; derived from the validated policy, never free-form."""

    timeout_s: int
    max_response_bytes: int
    tls_verify: bool = True

    @classmethod
    def from_policy(cls, policy: BrokerPolicy) -> "EgressConfig":
        policy.validate()
        return cls(
            timeout_s=policy.request_timeout_s,
            max_response_bytes=policy.max_response_bytes,
            tls_verify=True,
        )


@dataclass(frozen=True, slots=True)
class TransportAttestation:
    """Explicit statement about how an egress client reaches the provider."""

    mode: str
    tls_verified: bool
    context_owned: bool


@dataclass(frozen=True, slots=True)
class EgressResponse:
    """Validated provider response as returned by the transport."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """One fully validated egress target."""

    origin: str
    method: str
    path: str
    rule: RouteRule


class EgressTransport(Protocol):
    """Low-level connection opener (TLS by default, mock for tests).

    Each call receives its own cancellation handle; implementations register the
    connection they own so that only that request's I/O can be cancelled.
    """

    def open(
        self,
        host: str,
        port: int,
        timeout: float,
        cancellation: "_Cancellation",
    ) -> object: ...


def _close_quietly(target: object | None) -> None:
    if target is None:
        return
    try:
        target.close()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - close failures are not actionable
        pass


class _Cancellation:
    """Per-send cancellation state: the only owner of one request's I/O."""

    __slots__ = ("_event", "_lock", "_resources", "_outcome")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._resources: list[object] = []
        self._outcome: tuple[bool, object] | None = None

    def register(self, resource: object) -> None:
        """Register a resource; close it immediately if already cancelled."""

        close_now = False
        with self._lock:
            if self._event.is_set():
                close_now = True
            else:
                self._resources.append(resource)
        if close_now:
            _close_quietly(resource)

    def cancel(self) -> None:
        with self._lock:
            self._event.set()
            resources = self._resources
            self._resources = []
            outcome = self._outcome
            self._outcome = None
        if outcome is not None:
            failed, value = outcome
            if not failed and all(resource is not value for resource in resources):
                resources.append(value)
        for resource in resources:
            _close_quietly(resource)

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def publish(self, value: object, *, failed: bool = False) -> None:
        with self._lock:
            if not self._event.is_set():
                self._outcome = (failed, value)
                return
        if not failed:
            _close_quietly(value)

    def take_outcome(self) -> tuple[bool, object] | None:
        with self._lock:
            outcome = self._outcome
            self._outcome = None
            return outcome


class _FinalHTTPResponse(http.client.HTTPResponse):
    """Refuse informational responses before HTTPResponse.begin skips them."""

    def _read_status(self) -> tuple[str, int, str]:
        version, status, reason = super()._read_status()
        if 100 <= status < 200:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider sent an informational response")
        return version, status, reason


def _configure_connection(connection: http.client.HTTPConnection) -> None:
    # Our watchdog can clear sock while the write worker is being scheduled.
    # HTTPConnection.send must never open another socket in that case.
    connection.auto_open = False
    connection.response_class = _FinalHTTPResponse


def _new_client_context() -> ssl.SSLContext:
    """Create the verifying client context without environment key logging.

    ``ssl.create_default_context`` honours ``SSLKEYLOGFILE``; a context with key
    logging enabled would write TLS session secrets while certificate and
    hostname checks still pass, so the context is built explicitly and key
    logging is forced off.
    """

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    context.keylog_filename = None
    return context


def _verified_context(context: object) -> ssl.SSLContext:
    """Return ``context`` only when verification is forced and key logging is off."""

    if not isinstance(context, ssl.SSLContext):
        raise Refused(BrokerReason.POLICY_INVALID, "TLS context is not an SSLContext")
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise Refused(
            BrokerReason.POLICY_INVALID,
            "TLS context must enforce CERT_REQUIRED and hostname verification",
        )
    if getattr(context, "keylog_filename", None) is not None:
        raise Refused(
            BrokerReason.POLICY_INVALID,
            "TLS context must not write session keys to a key log",
        )
    return context


class TLSConnectionTransport:
    """Verifying HTTPS transport; context ownership stays inside this object."""

    is_mock_transport = False
    context_owned = True

    def __init__(self) -> None:
        self._context = _verified_context(_new_client_context())

    def ssl_snapshot(self) -> dict[str, object]:
        """Return verification facts without exposing the mutable context."""

        return {
            "verify_mode": int(self._context.verify_mode),
            "check_hostname": self._context.check_hostname,
            "minimum_version": self._context.minimum_version.name,
            "context_owned": True,
            "key_logging": getattr(self._context, "keylog_filename", None) is not None,
        }

    def _assert_verifying(self) -> ssl.SSLContext:
        return _verified_context(self._context)

    def open(
        self,
        host: str,
        port: int,
        timeout: float,
        cancellation: _Cancellation,
    ) -> object:
        context = self._assert_verifying()
        connection = http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=context
        )
        _configure_connection(connection)
        # Register before connect so a deadline can cancel this request's I/O
        # even while DNS or the handshake is still pending.  Cancellation state
        # is per call; there is no transport-wide pending slot.
        cancellation.register(connection)
        connection.connect()
        return connection


class LoopbackMockTransport:
    """Explicit test-only plaintext transport.

    With the default connection factory the real socket is pinned to one
    ``127.0.0.1`` endpoint and every other target is refused.  An injected
    ``connection_factory`` is a test seam for fake connections; it is only
    reachable through :meth:`HttpEgressClient.for_mock`.
    """

    is_mock_transport = True
    context_owned = False

    def __init__(
        self,
        *,
        port: int | None = None,
        connection_factory: Callable[[str, int, float, "_Cancellation"], object] | None = None,
    ) -> None:
        self._connection_factory = connection_factory
        self._endpoint: tuple[str, int] | None = None
        if connection_factory is None:
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("the loopback mock transport requires an explicit port")
            self._endpoint = (LOOPBACK_HOST, port)
        elif port is not None:
            raise ValueError("a custom connection factory must not also declare a port")

    @property
    def endpoint(self) -> tuple[str, int] | None:
        return self._endpoint

    def open(
        self,
        host: str,
        port: int,
        timeout: float,
        cancellation: _Cancellation,
    ) -> object:
        if self._endpoint is not None and (host, port) != self._endpoint:
            raise Refused(
                BrokerReason.LOOPBACK_MISMATCH,
                "loopback transport target does not match its configured endpoint",
            )
        if self._connection_factory is not None:
            connection = self._connection_factory(host, port, timeout, cancellation)
            if connection is None:  # pragma: no cover - defensive
                raise Refused(BrokerReason.TRANSPORT_ERROR, "connection factory returned nothing")
            if isinstance(connection, http.client.HTTPConnection):
                _configure_connection(connection)
            cancellation.register(connection)
            return connection
        connection = http.client.HTTPConnection(host, port=port, timeout=timeout)
        _configure_connection(connection)
        cancellation.register(connection)
        connection.connect()
        return connection


class EgressClient(Protocol):
    """Injected transport used by the broker."""

    def config(self) -> EgressConfig: ...

    def mode(self) -> str: ...

    def transport_attestation(self) -> TransportAttestation: ...

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse: ...


class _Deadline:
    """One absolute monotonic deadline shared by every blocking phase."""

    __slots__ = ("_monotonic", "_deadline")

    def __init__(self, monotonic: Callable[[], float], timeout_s: int) -> None:
        self._monotonic = monotonic
        self._deadline = monotonic() + timeout_s

    def remaining(self) -> float:
        left = self._deadline - self._monotonic()
        if left <= 0:
            raise Refused(
                BrokerReason.TIMEOUT, "provider request exceeded the monotonic deadline"
            )
        return left

    def check(self) -> None:
        self.remaining()

    def arm(self, sock: object | None) -> None:
        """Set the socket timeout to the remaining budget before one read."""

        left = self.remaining()
        if sock is None or not hasattr(sock, "settimeout"):
            return
        try:
            sock.settimeout(left)
        except OSError:  # pragma: no cover - closed socket race
            pass


def _call_with_deadline(
    operation: Callable[[], object],
    deadline: _Deadline,
    cancellation: _Cancellation,
) -> object:
    """Run one blocking phase and bound it by the absolute deadline.

    DNS resolution, TCP connect, the TLS handshake and response-header parsing
    can stay inside one C call that no socket timeout is guaranteed to
    interrupt.  The phase runs in a daemon worker; on expiry only this request's
    cancellation handle closes the registered connection and any result the
    caller has yet to claim. Late results are closed by the worker.
    """

    def run() -> None:
        try:
            deadline.check()
            if cancellation.is_cancelled():
                return
            value = operation()
        except BaseException as exc:  # noqa: BLE001 - re-raised in caller thread
            cancellation.publish(exc, failed=True)
        else:
            cancellation.publish(value)

    worker = threading.Thread(target=run, daemon=True, name="a04-egress-phase")
    try:
        wait_for = deadline.remaining()
    except Refused:
        cancellation.cancel()
        raise
    worker.start()
    worker.join(wait_for)
    if worker.is_alive():
        cancellation.cancel()
        raise Refused(
            BrokerReason.TIMEOUT, "provider phase exceeded the monotonic deadline"
        )
    outcome = cancellation.take_outcome()
    if outcome is None:
        raise Refused(
            BrokerReason.TIMEOUT, "provider phase was cancelled"
        )
    failed, value = outcome
    if failed:
        assert isinstance(value, BaseException)
        raise value
    return value


def validate_target(policy: BrokerPolicy, origin: object, method: object, path: object) -> ValidatedTarget:
    """Validate one egress target against ``policy``; return canonical values."""

    if not isinstance(policy, BrokerPolicy):
        raise TypeError("policy must be a BrokerPolicy")
    policy.validate()
    canonical = caller_origin(origin)
    if canonical not in policy.allowed_origins:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin is not in the allowlist")
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed")
    canonical_path = validate_path(path)
    rule = policy.route_for(method, canonical_path)
    if rule is not None:
        return ValidatedTarget(origin=canonical, method=method, path=canonical_path, rule=rule)
    if policy.method_allowed_for_path(canonical_path):
        raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed for this path")
    raise Refused(BrokerReason.ROUTE_NOT_ALLOWED, "path is not in the route allowlist")


def _owned_socket(connection: object, response: object | None = None) -> object | None:
    """Return the socket the transport owns for this request, if reachable."""

    sock = getattr(connection, "sock", None)
    if sock is not None:
        return sock
    if response is not None:
        fp = getattr(response, "fp", None)
        raw = getattr(fp, "raw", None)
        for candidate in (getattr(raw, "_sock", None), getattr(fp, "_sock", None)):
            if candidate is not None:
                return candidate
    return None


def _response_has_header_defects(response: object) -> bool:
    """True when the stdlib parser recorded a defect for the provider headers."""

    for holder in (getattr(response, "headers", None), getattr(response, "msg", None)):
        if holder is None:
            continue
        defects = getattr(holder, "defects", ()) or ()
        if defects:
            return True
    return False


class _ChunkedBodyReader:
    """Authoritative chunked reader using only single-read operations."""

    def __init__(
        self,
        fp: object,
        deadline: _Deadline,
        sock: object | None,
        max_body_bytes: int,
    ) -> None:
        if fp is None or not hasattr(fp, "read1"):
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                "provider chunked response has no single-read body stream",
            )
        self._fp = fp
        self._deadline = deadline
        self._sock = sock
        self._max_body_bytes = max_body_bytes

    def _read1(self, size: int, *, context: str) -> bytes:
        self._deadline.arm(self._sock)
        data = self._fp.read1(size)  # type: ignore[attr-defined]
        if not isinstance(data, bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} is not bytes")
        self._deadline.check()
        if not data:
            raise Refused(
                BrokerReason.RESPONSE_INVALID, f"provider response ended during {context}"
            )
        return data

    def _read_exactly(self, amount: int, *, context: str) -> bytes:
        chunks: list[bytes] = []
        remaining = amount
        while remaining > 0:
            data = self._read1(min(remaining, READ_CHUNK_BYTES), context=context)
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)

    def _read_line(self, limit: int, *, context: str) -> bytes:
        line = bytearray()
        while len(line) < limit:
            byte = self._read1(1, context=context)
            line += byte
            if byte == b"\n":
                break
        if len(line) >= limit and not line.endswith(b"\r\n"):
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} is too long")
        if not line.endswith(b"\r\n"):
            raise Refused(
                BrokerReason.RESPONSE_INVALID, f"{context} is not CRLF-terminated"
            )
        body = bytes(line[:-2])
        if b"\r" in body or b"\n" in body:
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} contains a bare CR/LF")
        return body

    @staticmethod
    def _validate_trailer_field(line: bytes) -> None:
        if b":" not in line:
            raise Refused(BrokerReason.RESPONSE_INVALID, "trailer field has no colon")
        raw_name, raw_value = line.split(b":", 1)
        name_bytes = raw_name.lower()
        if not name_bytes or any(byte not in _TOKEN_BYTES for byte in name_bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, "trailer field name is invalid")
        name = name_bytes.decode("ascii")
        value = raw_value
        # OWS after the colon is legal trailer syntax; nothing else is.
        if value.startswith(b" "):
            value = value[1:]
        if value.startswith(b" ") or value.endswith(b" "):
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                "trailer field value has edge whitespace",
            )
        if any(chr(byte) not in _PRINTABLE for byte in value):
            raise Refused(BrokerReason.RESPONSE_INVALID, "trailer field value is invalid")
        if name in FORBIDDEN_TRAILER_HEADERS:
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                f"forbidden trailer field {name}",
            )

    def read(self) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_text = self._read_line(MAX_CHUNK_LINE_BYTES, context="chunk size line")
            if b";" in size_text:
                raise Refused(
                    BrokerReason.RESPONSE_INVALID, "unsupported chunk extension"
                )
            if not size_text or any(byte not in b"0123456789abcdefABCDEF" for byte in size_text):
                raise Refused(BrokerReason.RESPONSE_INVALID, "chunk size is not strict hex")
            size = int(size_text, 16)
            if size == 0:
                break
            if total + size > self._max_body_bytes:
                raise Refused(
                    BrokerReason.RESPONSE_TOO_LARGE,
                    "provider response exceeds the byte ceiling",
                )
            chunks.append(self._read_exactly(size, context="chunk data"))
            terminator = self._read_exactly(2, context="chunk terminator")
            if terminator != b"\r\n":
                raise Refused(
                    BrokerReason.RESPONSE_INVALID, "chunk data is not terminated"
                )
            total += size
        trailer_bytes = 0
        trailer_lines = 0
        while True:
            line = self._read_line(MAX_TRAILER_LINE_BYTES, context="chunk trailer")
            trailer_lines += 1
            trailer_bytes += len(line) + 2
            if trailer_lines > MAX_TRAILER_LINES or trailer_bytes > MAX_TRAILER_BYTES:
                raise Refused(BrokerReason.RESPONSE_INVALID, "chunk trailer is too large")
            if not line:
                break
            self._validate_trailer_field(line)
        self._deadline.check()
        return b"".join(chunks)


class HttpEgressClient:
    """``http.client`` implementation of :class:`EgressClient`."""

    def __init__(
        self,
        policy: BrokerPolicy,
        *,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        self._policy = policy
        self._config = EgressConfig.from_policy(policy)
        self._transport: EgressTransport = TLSConnectionTransport()
        self._monotonic = monotonic if monotonic is not None else time.monotonic
        if not callable(self._monotonic):
            raise TypeError("monotonic must be callable")

    @classmethod
    def for_mock(
        cls,
        policy: BrokerPolicy,
        *,
        transport: LoopbackMockTransport,
        monotonic: Callable[[], float] | None = None,
    ) -> "HttpEgressClient":
        """Explicit mock construction path (plaintext, test-only)."""

        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        if not isinstance(transport, LoopbackMockTransport):
            raise TypeError("for_mock requires a LoopbackMockTransport")
        instance = cls.__new__(cls)
        instance._policy = policy
        instance._config = EgressConfig.from_policy(policy)
        instance._transport = transport
        instance._monotonic = monotonic if monotonic is not None else time.monotonic
        if not callable(instance._monotonic):
            raise TypeError("monotonic must be callable")
        return instance

    def config(self) -> EgressConfig:
        return self._config

    def mode(self) -> str:
        return "mock" if getattr(self._transport, "is_mock_transport", False) else "tls"

    def transport_attestation(self) -> TransportAttestation:
        """Explicitly describe whether this client reaches the provider via TLS."""

        if getattr(self._transport, "is_mock_transport", False):
            return TransportAttestation(mode="mock", tls_verified=False, context_owned=False)
        assert isinstance(self._transport, TLSConnectionTransport)
        snapshot = self._transport.ssl_snapshot()
        verified = (
            snapshot["verify_mode"] == int(ssl.CERT_REQUIRED)
            and snapshot["check_hostname"] is True
            and snapshot.get("context_owned") is True
            and snapshot.get("key_logging") is False
        )
        return TransportAttestation(mode="tls", tls_verified=verified, context_owned=True)

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        """Send one validated request, mapping failures to sanitised refusals."""

        failure: tuple[BrokerReason, str] | None = None
        try:
            return self._send(origin, method, path, headers, body)
        except Refused:
            raise
        except TimeoutError:
            failure = (BrokerReason.TIMEOUT, "provider request timed out")
        except http.client.IncompleteRead:
            failure = (BrokerReason.RESPONSE_INVALID, "provider response ended prematurely")
        except ValueError:
            failure = (BrokerReason.RESPONSE_INVALID, "provider response is invalid")
        except ssl.SSLError:
            failure = (BrokerReason.TRANSPORT_ERROR, "TLS connection failed")
        except http.client.HTTPException:
            failure = (BrokerReason.TRANSPORT_ERROR, "provider protocol error")
        except OSError:
            failure = (BrokerReason.TRANSPORT_ERROR, "provider connection failed")
        assert failure is not None
        # Raised outside every ``except`` block: the raw provider/parser error is
        # not retained in ``__context__`` or ``__cause__``.
        raise Refused(*failure)

    def _send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        target = validate_target(self._policy, origin, method, path)
        if not isinstance(body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")
        if len(body) > self._policy.max_request_bytes:
            raise Refused(BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the byte ceiling")
        if not isinstance(headers, Mapping):
            raise Refused(BrokerReason.REQUEST_INVALID, "headers must be a mapping")
        supplied = validate_transport_headers(tuple(dict(headers).items()))
        reject_transport_owned_headers(supplied)
        request_headers = dict(supplied)
        parsed = urlsplit(target.origin)
        host = parsed.hostname
        if not host:  # pragma: no cover - caller_origin guarantees a host
            raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin has no host")
        port = parsed.port or 443

        deadline = _Deadline(self._monotonic, self._config.timeout_s)
        cancellation = _Cancellation()
        connection: object | None = None
        response: object | None = None
        sock: object | None = None
        try:
            connection = _call_with_deadline(
                lambda: self._transport.open(
                    host, port, deadline.remaining(), cancellation
                ),
                deadline,
                cancellation,
            )
            deadline.check()
            sock = _owned_socket(connection)
            _call_with_deadline(
                lambda: connection.request(  # type: ignore[attr-defined]
                    target.method,
                    target.path,
                    body=body or None,
                    headers=request_headers,
                ),
                deadline,
                cancellation,
            )
            deadline.check()
            response = _call_with_deadline(
                lambda: connection.getresponse(),  # type: ignore[attr-defined]
                deadline,
                cancellation,
            )
            deadline.check()
            status = getattr(response, "status", None)
            if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
            if is_redirect(status):
                raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
            if _response_has_header_defects(response):
                raise Refused(
                    BrokerReason.RESPONSE_INVALID,
                    "provider response headers failed strict parsing",
                )
            headers_validated = validate_response_headers(response.getheaders())  # type: ignore[attr-defined]
            framing: ResponseFraming = validate_response_framing(headers_validated)
            if (
                framing.length is not None
                and framing.length > self._config.max_response_bytes
            ):
                raise Refused(
                    BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                )
            sock = _owned_socket(connection, response)
            if framing.is_chunked:
                body_bytes = _ChunkedBodyReader(
                    getattr(response, "fp", None),
                    deadline,
                    sock,
                    self._config.max_response_bytes,
                ).read()
            else:
                body_bytes = self._read_counted_body(response, deadline, sock)
            deadline.check()
            if framing.length is not None and len(body_bytes) != framing.length:
                raise Refused(
                    BrokerReason.RESPONSE_INVALID,
                    "provider body length does not match content-length",
                )
            return EgressResponse(status=status, headers=headers_validated, body=body_bytes)
        finally:
            cancellation.cancel()
            _close_quietly(response)
            _close_quietly(connection)

    # -- internals --------------------------------------------------------

    @staticmethod
    def _read_counted_body(
        response: object, deadline: _Deadline, sock: object | None
    ) -> bytes:
        """Read a content-length body with single-read socket operations."""

        read1 = getattr(response, "read1", None)
        reader = read1 if callable(read1) else getattr(response, "read", None)
        if not callable(reader):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider response has no body reader")
        chunks: list[bytes] = []
        while True:
            deadline.arm(sock)
            chunk = reader(READ_CHUNK_BYTES)
            if not isinstance(chunk, bytes):
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider body is not bytes")
            if not chunk:
                break
            chunks.append(chunk)
            deadline.check()
        return b"".join(chunks)


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressConfig",
    "EgressResponse",
    "EgressTransport",
    "FORBIDDEN_TRAILER_HEADERS",
    "HttpEgressClient",
    "LOOPBACK_HOST",
    "LoopbackMockTransport",
    "READ_CHUNK_BYTES",
    "TLSConnectionTransport",
    "TransportAttestation",
    "ValidatedTarget",
    "is_redirect",
    "validate_target",
]
