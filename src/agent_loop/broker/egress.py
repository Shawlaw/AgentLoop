"""Target validation and the single egress transport for the broker (A04).

Threat boundary
---------------
The broker is the only component allowed to talk to a model provider, and it
talks to exactly one class of destination: an exact https origin from
:class:`~agent_loop.broker.policy.BrokerPolicy`, on an allowlisted method and a
path that passed the single strict grammar in :mod:`agent_loop.broker.wire`.
Callers never supply a URL, a host, a scheme or a redirect target, so the broker
cannot be used as a general relay, an SSRF pivot or an open proxy.

Transport guarantees:

* the default transport is TLS with certificate **and** hostname verification
  forced on (``ssl.create_default_context`` + ``CERT_REQUIRED`` +
  ``check_hostname``).  There is no configuration switch that weakens it;
* the client derives its timeout and response ceiling from the *validated*
  policy (``EgressConfig.from_policy``), so a transport cannot be built with a
  different budget than the policy the broker enforced;
* the only shipped plaintext transport, :class:`LoopbackPlaintextTransport`, is
  restricted to one explicit ``127.0.0.1`` host and port and refuses any other
  destination.  It exists for the loopback mock-provider integration tests;
* one monotonic deadline covers connection establishment, response headers and
  the whole body read, so incremental progress cannot outlive the configured
  timeout;
* the entire 300-399 redirect class is refused, the body is read with a hard
  byte ceiling, and the socket is always closed;
* header shape and wire encoding are validated at this boundary too, and no
  header value, body or exception text is logged.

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
    """Low-level connection opener (TLS by default)."""

    def open(self, host: str, port: int, timeout: float) -> object: ...


class TLSConnectionTransport:
    """Verifying HTTPS transport; certificate and hostname checks are mandatory."""

    def __init__(self) -> None:
        self._context = ssl.create_default_context()
        self._context.verify_mode = ssl.CERT_REQUIRED
        self._context.check_hostname = True

    def tls_context(self) -> ssl.SSLContext:
        """Exposed so tests can assert the verification settings."""

        return self._context

    def open(self, host: str, port: int, timeout: float) -> object:
        return http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=self._context
        )


class LoopbackPlaintextTransport:
    """Test-only plaintext transport pinned to one ``127.0.0.1`` endpoint.

    It refuses to connect anywhere else, so a regression in target validation
    cannot silently send the credential to an unintended loopback service.
    """

    def __init__(self, *, host: str = LOOPBACK_HOST, port: int) -> None:
        if host != LOOPBACK_HOST:
            raise ValueError("the loopback transport only accepts 127.0.0.1")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("the loopback transport requires an explicit port")
        self._host = host
        self._port = port

    @property
    def endpoint(self) -> tuple[str, int]:
        return (self._host, self._port)

    def open(self, host: str, port: int, timeout: float) -> object:
        if (host, port) != (self._host, self._port):
            raise Refused(
                BrokerReason.LOOPBACK_MISMATCH,
                "loopback transport target does not match its configured endpoint",
            )
        return http.client.HTTPConnection(host, port=port, timeout=timeout)


class EgressClient(Protocol):
    """Injected transport used by the broker."""

    def config(self) -> EgressConfig: ...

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

    The timeout and response ceiling come from the validated policy; TLS
    verification cannot be disabled.  A non-default transport may be injected
    (tests); the only shipped alternative is the loopback plaintext transport.
    """

    def __init__(
        self,
        policy: BrokerPolicy,
        *,
        transport: EgressTransport | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        self._config = EgressConfig.from_policy(policy)
        self._transport = transport if transport is not None else TLSConnectionTransport()
        self._monotonic = monotonic if monotonic is not None else time.monotonic
        if not callable(self._monotonic):
            raise TypeError("monotonic must be callable")

    def config(self) -> EgressConfig:
        return self._config

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        canonical = caller_origin(origin)
        parsed = urlsplit(canonical)
        host = parsed.hostname
        if not host:  # pragma: no cover - caller_origin guarantees a host
            raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin has no host")
        port = parsed.port or 443
        if not isinstance(method, str) or method not in ALLOWED_METHODS:
            raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed")
        canonical_path = validate_path(path)
        if not isinstance(body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")
        request_headers = validate_transport_headers(tuple(dict(headers).items()))

        deadline = self._monotonic() + self._config.timeout_s

        def remaining() -> float:
            left = deadline - self._monotonic()
            if left <= 0:
                raise Refused(BrokerReason.TIMEOUT, "provider request exceeded the monotonic deadline")
            return left

        connection = self._transport.open(host, port, remaining())
        try:
            remaining()
            connection.request(  # type: ignore[attr-defined]
                method,
                canonical_path,
                body=body or None,
                headers=dict(request_headers),
            )
            self._set_socket_timeout(connection, remaining())
            response = connection.getresponse()  # type: ignore[attr-defined]
            status = getattr(response, "status", None)
            if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
            if is_redirect(status):
                raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
            raw_headers = response.getheaders()
            headers_validated = validate_response_headers(raw_headers)
            declared = response.getheader("content-length")
            if declared is not None:
                try:
                    declared_bytes = int(declared)
                except (TypeError, ValueError) as exc:
                    raise Refused(
                        BrokerReason.RESPONSE_INVALID, "provider sent an invalid content-length"
                    ) from exc
                if declared_bytes > self._config.max_response_bytes:
                    raise Refused(
                        BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                    )
            chunks: list[bytes] = []
            total = 0
            while True:
                self._set_socket_timeout(connection, remaining())
                chunk = response.read(READ_CHUNK_BYTES)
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
            return EgressResponse(status=status, headers=headers_validated, body=b"".join(chunks))
        except Refused:
            raise
        except TimeoutError as exc:
            raise Refused(BrokerReason.TIMEOUT, "provider request timed out") from exc
        except ssl.SSLError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "TLS handshake failed") from exc
        except http.client.HTTPException as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider protocol error") from exc
        except OSError as exc:
            raise Refused(BrokerReason.TRANSPORT_ERROR, "provider connection failed") from exc
        finally:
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
    "LoopbackPlaintextTransport",
    "READ_CHUNK_BYTES",
    "TLSConnectionTransport",
    "ValidatedTarget",
    "is_redirect",
    "validate_target",
]
