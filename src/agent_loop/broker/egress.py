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
  explicitly opted-in mock attestation).  The TLS context is created and owned
  internally - there is no factory parameter that could retain an alias - and
  verification is re-asserted immediately before each connect;
* one absolute monotonic deadline is enforced *inside* each blocking phase:
  connection establishment (including DNS and TLS handshake), the request write
  and response-header parsing run under a deadline watchdog that closes the
  owned socket, while body reads use single-read buffers with a per-read socket
  timeout derived from the same absolute deadline.  The deadline is checked again
  after the final (empty) read;
* provider framing is classified exactly once (:class:`ResponseFraming`) and the
  body reader consumes that classification: content-length bodies are counted and
  compared byte-for-byte, chunked bodies are parsed by this module (complete
  chunk terminators and trailer blank line required), so the parser that decides
  framing and the parser that reads the body cannot disagree;
* the whole 300-399 redirect class is refused, bodies respect the byte ceiling,
  the connection and its socket are always closed.

Real provider egress with a real key is BLOCKED (no owner credential or
authorization).  See ``README.md``.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit

from .errors import BrokerReason, Refused
from .policy import ALLOWED_METHODS, BrokerPolicy, RouteRule, caller_origin
from .wire import (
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

LOOPBACK_HOST = "127.0.0.1"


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
    """Explicit statement about how an egress client reaches the provider.

    The broker requires this attestation at construction (R4): a client that
    merely exposes ``config()`` and ``send()`` cannot be treated as TLS by
    default, and a mock/plaintext client is only accepted with an explicit
    test-only opt-in.
    """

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
    """One fully validated egress target.

    ``origin`` and ``path`` are the canonical representations; only these may be
    forwarded or recorded.
    """

    origin: str
    method: str
    path: str
    rule: RouteRule


class EgressTransport(Protocol):
    """Low-level connection opener (TLS by default, mock for tests)."""

    def open(self, host: str, port: int, timeout: float) -> object: ...


def _verified_context(context: object) -> ssl.SSLContext:
    """Return ``context`` only when certificate and hostname checks are forced."""

    if not isinstance(context, ssl.SSLContext):
        raise Refused(BrokerReason.POLICY_INVALID, "TLS context is not an SSLContext")
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise Refused(
            BrokerReason.POLICY_INVALID,
            "TLS context must enforce CERT_REQUIRED and hostname verification",
        )
    return context


class TLSConnectionTransport:
    """Verifying HTTPS transport; context ownership stays inside this object.

    The ``SSLContext`` is created here and never handed to an external factory or
    caller.  The only public observation is :meth:`ssl_snapshot`; the context is
    re-validated immediately before every connection and the exact validated
    object is passed to ``HTTPSConnection``.
    """

    is_mock_transport = False
    context_owned = True

    def __init__(self) -> None:
        self._context = _verified_context(ssl.create_default_context())
        self._pending: object | None = None

    def cancel(self) -> None:
        """Cancel a connection attempt that is still inside ``open()``."""

        pending = self._pending
        self._pending = None
        _close_quietly(pending)

    def ssl_snapshot(self) -> dict[str, object]:
        """Return verification facts without exposing the mutable context."""

        return {
            "verify_mode": int(self._context.verify_mode),
            "check_hostname": self._context.check_hostname,
            "minimum_version": self._context.minimum_version.name,
            "context_owned": True,
        }

    def _assert_verifying(self) -> ssl.SSLContext:
        return _verified_context(self._context)

    def open(self, host: str, port: int, timeout: float) -> object:
        context = self._assert_verifying()
        connection = http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=context
        )
        # Connect eagerly so the deadline covers DNS, TCP and the TLS handshake
        # inside the client's deadline wrapper rather than inside request().
        self._pending = connection
        try:
            connection.connect()
        finally:
            self._pending = None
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

    def cancel(self) -> None:
        """Cancel a connection attempt that is still inside ``open()``."""

        pending = getattr(self, "_pending", None)
        self._pending = None
        _close_quietly(pending)

    def __init__(
        self,
        *,
        port: int | None = None,
        connection_factory: Callable[[str, int, float], object] | None = None,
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

    def open(self, host: str, port: int, timeout: float) -> object:
        if self._endpoint is not None and (host, port) != self._endpoint:
            raise Refused(
                BrokerReason.LOOPBACK_MISMATCH,
                "loopback transport target does not match its configured endpoint",
            )
        if self._connection_factory is not None:
            connection = self._connection_factory(host, port, timeout)
            if connection is None:  # pragma: no cover - defensive
                raise Refused(BrokerReason.TRANSPORT_ERROR, "connection factory returned nothing")
            return connection
        connection = http.client.HTTPConnection(host, port=port, timeout=timeout)
        self._pending = connection
        try:
            connection.connect()
        finally:
            self._pending = None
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

        if sock is None or not hasattr(sock, "settimeout"):
            return
        try:
            sock.settimeout(max(self.remaining(), 0.001))
        except OSError:  # pragma: no cover - closed socket race
            pass


def _call_with_deadline(
    operation: Callable[[], object],
    deadline: _Deadline,
    cleanup: Callable[[], None],
) -> object:
    """Run one blocking phase and bound it by the absolute deadline.

    DNS resolution, TCP connect, the TLS handshake and response-header parsing
    can stay inside one C call that no socket timeout is guaranteed to
    interrupt.  The phase therefore runs in a daemon worker; when the absolute
    deadline expires the owned socket is closed (which also cancels the pending
    I/O) and the request fails with ``TIMEOUT``.  A worker that is still alive
    after its socket was closed is left to unwind on its own; it cannot affect
    the request result.
    """

    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            outcome["value"] = operation()
        except BaseException as exc:  # noqa: BLE001 - re-raised in caller thread
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True, name="a04-egress-phase")
    try:
        wait_for = deadline.remaining()
    except Refused:
        cleanup()
        raise
    worker.start()
    worker.join(wait_for)
    if worker.is_alive():
        cleanup()
        raise Refused(
            BrokerReason.TIMEOUT, "provider phase exceeded the monotonic deadline"
        )
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return outcome["value"]


def validate_target(policy: BrokerPolicy, origin: object, method: object, path: object) -> ValidatedTarget:
    """Validate one egress target against ``policy``; return canonical values.

    Raises:
        Refused: ``HTTPS_REQUIRED`` for a non-https caller origin,
            ``ORIGIN_NOT_ALLOWED`` for any origin outside the allowlist or with
            an ambiguous shape, ``METHOD_NOT_ALLOWED`` for a disallowed method
            (including a known path called with the wrong method),
            ``ROUTE_NOT_ALLOWED`` for an unknown path and ``PATH_INVALID`` for a
            path outside the single strict grammar.
    """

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


def _close_quietly(target: object | None) -> None:
    if target is None:
        return
    try:
        target.close()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - close failures are not actionable
        pass


class _ChunkedBodyReader:
    """Authoritative chunked reader; never delegates framing to http.client."""

    def __init__(self, fp: object, deadline: _Deadline, sock: object | None) -> None:
        if fp is None or not hasattr(fp, "read") or not hasattr(fp, "readline"):
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                "provider chunked response has no readable body stream",
            )
        self._fp = fp
        self._deadline = deadline
        self._sock = sock

    def _read_some(self, amount: int, *, context: str) -> bytes:
        self._deadline.arm(self._sock)
        data = self._fp.read(amount)  # type: ignore[attr-defined]
        if not isinstance(data, bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} is not bytes")
        self._deadline.check()
        return data

    def _read_exactly(self, amount: int, *, context: str) -> bytes:
        chunks: list[bytes] = []
        remaining = amount
        while remaining > 0:
            data = self._read_some(remaining, context=context)
            if not data:
                raise Refused(
                    BrokerReason.RESPONSE_INVALID, f"provider response ended during {context}"
                )
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)

    def _read_line(self, limit: int, *, context: str) -> bytes:
        self._deadline.arm(self._sock)
        line = self._fp.readline(limit)  # type: ignore[attr-defined]
        if not isinstance(line, bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} is not bytes")
        self._deadline.check()
        if len(line) >= limit and not line.endswith(b"\r\n"):
            raise Refused(BrokerReason.RESPONSE_INVALID, f"{context} is too long")
        return line

    def read(self, max_bytes: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = self._read_line(MAX_CHUNK_LINE_BYTES, context="chunk size line")
            if not line.endswith(b"\r\n"):
                raise Refused(
                    BrokerReason.RESPONSE_INVALID, "chunk size line is not terminated"
                )
            size_text = line[:-2]
            if b";" in size_text:
                size_text = size_text.split(b";", 1)[0]
            if not size_text or any(byte not in b"0123456789abcdefABCDEF" for byte in size_text):
                raise Refused(BrokerReason.RESPONSE_INVALID, "chunk size is not strict hex")
            size = int(size_text, 16)
            if size == 0:
                break
            if total + size > max_bytes:
                raise Refused(
                    BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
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
            trailer_bytes += len(line)
            if trailer_lines > MAX_TRAILER_LINES or trailer_bytes > MAX_TRAILER_BYTES:
                raise Refused(BrokerReason.RESPONSE_INVALID, "chunk trailer is too large")
            if line == b"\r\n":
                break
            if not line.endswith(b"\r\n"):
                raise Refused(
                    BrokerReason.RESPONSE_INVALID,
                    "chunk trailer ended before the terminating blank line",
                )
        self._deadline.check()
        return b"".join(chunks)


class HttpEgressClient:
    """``http.client`` implementation of :class:`EgressClient`.

    Production construction is TLS-only and carries no injectable transport.
    Tests must use :meth:`for_mock`, which requires an explicit
    :class:`LoopbackMockTransport`.
    """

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
        # The client enforces its own construction policy: exact target, route,
        # header grammar, transport-owned header prohibition and request byte
        # ceiling, all before opening anything.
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
        connection: object | None = None
        response: object | None = None
        sock: object | None = None
        try:
            def cleanup() -> None:
                transport_cancel()
                _close_quietly(sock)
                _close_quietly(response)
                _close_quietly(connection)

            def transport_cancel() -> None:
                cancel = getattr(self._transport, "cancel", None)
                if callable(cancel):
                    cancel()

            connection = _call_with_deadline(
                lambda: self._transport.open(host, port, deadline.remaining()),
                deadline,
                cleanup,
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
                cleanup,
            )
            deadline.check()
            response = _call_with_deadline(
                lambda: connection.getresponse(),  # type: ignore[attr-defined]
                deadline,
                cleanup,
            )
            deadline.check()
            status = getattr(response, "status", None)
            if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
            if is_redirect(status):
                raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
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
                    getattr(response, "fp", None), deadline, sock
                ).read(self._config.max_response_bytes)
            else:
                body_bytes = self._read_counted_body(response, deadline, sock)
            # A late final read must not complete a request that outlived the
            # deadline, even though every individual read made progress.
            deadline.check()
            if framing.length is not None and len(body_bytes) != framing.length:
                raise Refused(
                    BrokerReason.RESPONSE_INVALID,
                    "provider body length does not match content-length",
                )
            return EgressResponse(
                status=status, headers=headers_validated, body=body_bytes
            )
        except Refused:
            raise
        except TimeoutError as exc:
            raise Refused(BrokerReason.TIMEOUT, "provider request timed out") from exc
        except http.client.IncompleteRead as exc:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider response ended prematurely") from exc
        except ValueError as exc:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider response is invalid") from exc
        except ssl.SSLError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "TLS connection failed") from exc
        except http.client.HTTPException as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider protocol error") from exc
        except OSError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider connection failed") from exc
        finally:
            transport_cancel()
            _close_quietly(response)
            _close_quietly(connection)

    # -- internals --------------------------------------------------------

    @staticmethod
    def _read_counted_body(
        response: object, deadline: _Deadline, sock: object | None
    ) -> bytes:
        """Read a content-length body with a per-read absolute-deadline timeout."""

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
