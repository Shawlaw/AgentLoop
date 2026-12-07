"""Target validation and the single egress transport for the broker (A04).

Threat boundary
---------------
The broker is the only component allowed to talk to a model provider, and it
talks to exactly one class of destination: an exact https origin from
:class:`~agent_loop.broker.policy.BrokerPolicy`, on an allowlisted method and a
path that passed the single strict grammar in :mod:`agent_loop.broker.wire`.
Callers never supply a URL, a host, a scheme or a redirect target.

Transport guarantees:

* :class:`HttpEgressClient` holds its validated policy and enforces the exact
  target, the caller header grammar and the request byte ceiling **itself**
  before any connection is opened; it does not depend on ``Broker.handle``
  having validated first;
* the production transport is TLS-only (:class:`TLSConnectionTransport`): its
  ``SSLContext`` is private, verification is asserted at construction and again
  immediately before every connect, and the context handed to
  ``HTTPSConnection`` is the same verifying object.  There is no configuration
  switch that weakens it;
* plaintext is only reachable through the explicit mock construction path
  (:meth:`HttpEgressClient.for_mock` with a :class:`LoopbackMockTransport`);
  the shipped mock transport pins the real socket to one ``127.0.0.1`` endpoint
  and refuses every other destination;
* one absolute monotonic deadline covers connection establishment, the request
  write, response headers and the complete body read; the deadline is checked
  again after the final (empty) read, so late completion still maps to
  ``TIMEOUT``;
* provider framing is validated before any body is returned: duplicate
  singleton headers, conflicting or malformed ``Content-Length``, unsupported
  ``Transfer-Encoding``, missing framing, premature EOF and declared/received
  length mismatches are refused with stable reasons;
* the whole 300-399 redirect class is refused, bodies respect the byte ceiling,
  and the connection is always closed.

Real provider egress with a real key is BLOCKED (no owner credential or
authorization).  See ``README.md``.
"""

from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit

from .errors import BrokerReason, Refused
from .policy import ALLOWED_METHODS, BrokerPolicy, RouteRule, caller_origin
from .wire import (
    validate_path,
    validate_response_framing,
    validate_response_headers,
    validate_transport_headers,
)

#: Default response ceiling; the broker/client derive this from the policy.
DEFAULT_MAX_RESPONSE_BYTES = 8 << 20

#: Read granularity for the deadline-checked body loop.
READ_CHUNK_BYTES = 64 << 10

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
    """Verifying HTTPS transport; certificate and hostname checks are mandatory."""

    is_mock_transport = False

    def __init__(self, context_factory: Callable[[], ssl.SSLContext] | None = None) -> None:
        factory = context_factory if context_factory is not None else ssl.create_default_context
        self._context = _verified_context(factory())

    def ssl_snapshot(self) -> dict[str, object]:
        """Return verification facts without exposing the mutable context."""

        return {
            "verify_mode": int(self._context.verify_mode),
            "check_hostname": self._context.check_hostname,
            "minimum_version": self._context.minimum_version.name,
        }

    def _assert_verifying(self) -> None:
        _verified_context(self._context)

    def open(self, host: str, port: int, timeout: float) -> object:
        self._assert_verifying()
        connection = http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=self._context
        )
        # Connect eagerly so the deadline covers connection establishment and
        # connection failures surface here rather than inside request().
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
        connection.connect()
        return connection


class EgressClient(Protocol):
    """Injected transport used by the broker."""

    def config(self) -> EgressConfig: ...

    def mode(self) -> str: ...

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse: ...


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

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        # The client enforces its own construction policy: exact target, route,
        # header grammar and request byte ceiling, before opening anything.
        target = validate_target(self._policy, origin, method, path)
        if not isinstance(body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")
        if len(body) > self._policy.max_request_bytes:
            raise Refused(BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the byte ceiling")
        if not isinstance(headers, Mapping):
            raise Refused(BrokerReason.REQUEST_INVALID, "headers must be a mapping")
        request_headers = validate_transport_headers(tuple(dict(headers).items()))
        parsed = urlsplit(target.origin)
        host = parsed.hostname
        if not host:  # pragma: no cover - caller_origin guarantees a host
            raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin has no host")
        port = parsed.port or 443

        deadline = self._monotonic() + self._config.timeout_s

        def remaining() -> float:
            left = deadline - self._monotonic()
            if left <= 0:
                raise Refused(
                    BrokerReason.TIMEOUT, "provider request exceeded the monotonic deadline"
                )
            return left

        connection: object | None = None
        try:
            connection = self._transport.open(host, port, remaining())
            self._set_socket_timeout(connection, remaining())
            connection.request(  # type: ignore[attr-defined]
                target.method,
                target.path,
                body=body or None,
                headers=dict(request_headers),
            )
            self._set_socket_timeout(connection, remaining())
            response = connection.getresponse()  # type: ignore[attr-defined]
            remaining()
            status = getattr(response, "status", None)
            if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
            if is_redirect(status):
                raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
            headers_validated = validate_response_headers(response.getheaders())
            declared = validate_response_framing(headers_validated)
            if declared is not None and declared > self._config.max_response_bytes:
                raise Refused(
                    BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                self._set_socket_timeout(connection, remaining())
                try:
                    chunk = response.read(READ_CHUNK_BYTES)
                except http.client.IncompleteRead as exc:
                    raise Refused(
                        BrokerReason.RESPONSE_INVALID, "provider response ended prematurely"
                    ) from exc
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise Refused(BrokerReason.RESPONSE_INVALID, "provider body is not bytes")
                total += len(chunk)
                if total > self._config.max_response_bytes:
                    raise Refused(
                        BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                    )
                chunks.append(chunk)
            # A late final read must not complete a request that outlived the
            # deadline, even though every individual read made progress.
            remaining()
            if declared is not None and total != declared:
                raise Refused(
                    BrokerReason.RESPONSE_INVALID,
                    "provider body length does not match content-length",
                )
            return EgressResponse(
                status=status, headers=headers_validated, body=b"".join(chunks)
            )
        except Refused:
            raise
        except TimeoutError as exc:
            raise Refused(BrokerReason.TIMEOUT, "provider request timed out") from exc
        except http.client.IncompleteRead as exc:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider response ended prematurely") from exc
        except ValueError as exc:
            # http.client raises ValueError for unparsable framing headers such
            # as an invalid Content-Length; that is a provider protocol error.
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider response is invalid") from exc
        except ssl.SSLError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "TLS connection failed") from exc
        except http.client.HTTPException as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider protocol error") from exc
        except OSError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider connection failed") from exc
        finally:
            if connection is not None:
                self._close(connection)

    # -- internals --------------------------------------------------------

    @staticmethod
    def _set_socket_timeout(connection: object, timeout: float) -> None:
        sock = getattr(connection, "sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(max(timeout, 0.001))
            except OSError:  # pragma: no cover - closed socket race
                pass

    @staticmethod
    def _close(connection: object) -> None:
        try:
            connection.close()  # type: ignore[attr-defined]
        except Exception:  # pragma: no cover - close failures are not actionable
            pass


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
    "ValidatedTarget",
    "is_redirect",
    "validate_target",
]
