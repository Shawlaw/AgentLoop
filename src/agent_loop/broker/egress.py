"""Target validation and the single egress transport for the broker (A04).

Threat boundary
---------------
The broker is the only component allowed to talk to a model provider, and it
talks to exactly one class of destination: an exact https origin from
:class:`~agent_loop.broker.policy.BrokerPolicy`, on an allowlisted method and
path.  Callers never supply a URL, a host, a scheme or a redirect target, so the
broker cannot be used as a general relay, an SSRF pivot or an open proxy.

Transport guarantees:

* TLS verification is on (``ssl.create_default_context``); the client refuses a
  non-https origin even if a caller cleared the policy check;
* redirects are never followed.  ``http.client`` does not follow them, and a 3xx
  status is converted into a refusal before the body is read;
* the response is read with a hard byte ceiling, so a hostile provider (or a
  compromised mock) cannot exhaust broker memory;
* timeouts surface as a stable ``TIMEOUT`` refusal and the socket is always
  closed;
* no header value, body or exception text is logged by this module.

Local integration tests inject a plain-HTTP connection factory pointing at a
``127.0.0.1`` mock provider.  That exercises the request/response plumbing and
the refusal paths, but not real TLS: real provider egress with a real key is
BLOCKED (no owner credential/authorization).  See ``README.md``.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit

from .errors import BrokerReason, Refused
from .policy import ALLOWED_METHODS, BrokerPolicy, RouteRule, canonical_origin

#: Statuses that would redirect the broker; they are refused, never followed.
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

#: Default response ceiling; the broker passes the policy value explicitly.
DEFAULT_MAX_RESPONSE_BYTES = 8 << 20

MAX_PATH_CHARS = 512

#: Connection factory signature: ``(host, port, timeout) -> connection``.
ConnectionFactory = Callable[[str, int, float], object]


@dataclass(frozen=True, slots=True)
class EgressResponse:
    """Raw provider response as returned by the transport."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


class EgressClient(Protocol):
    """Injected transport used by the broker."""

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse: ...


def validate_path(path: str) -> str:
    """Return a normalised request path or refuse with ``PATH_INVALID``."""

    if not isinstance(path, str) or not path:
        raise Refused(BrokerReason.PATH_INVALID, "path must be a non-empty string")
    if len(path) > MAX_PATH_CHARS:
        raise Refused(BrokerReason.PATH_INVALID, f"path exceeds {MAX_PATH_CHARS} characters")
    if not path.startswith("/"):
        raise Refused(BrokerReason.PATH_INVALID, "path must be absolute")
    if any(character in path for character in ("\x00", "?", "#", "\\")):
        raise Refused(BrokerReason.PATH_INVALID, "path contains forbidden characters")
    if any(character.isspace() for character in path):
        raise Refused(BrokerReason.PATH_INVALID, "path must not contain whitespace")
    if "//" in path:
        raise Refused(BrokerReason.PATH_INVALID, "path is not normalised")
    if path != "/" and path.endswith("/"):
        raise Refused(BrokerReason.PATH_INVALID, "path must not end with '/'")
    for segment in path.split("/")[1:]:
        if segment in {"", ".", ".."}:
            raise Refused(BrokerReason.PATH_INVALID, "path is not normalised")
    return path


def validate_target(policy: BrokerPolicy, origin: str, method: str, path: str) -> RouteRule:
    """Validate one egress target against ``policy``; return the matched route.

    Raises:
        Refused: ``POLICY_INVALID`` if the policy itself is broken,
            ``HTTPS_REQUIRED`` for a non-https origin, ``ORIGIN_NOT_ALLOWED`` for
            any origin outside the allowlist, ``METHOD_NOT_ALLOWED`` for a
            disallowed method (including a known path called with the wrong
            method), ``ROUTE_NOT_ALLOWED`` for an unknown path and
            ``PATH_INVALID`` for a malformed path.
    """

    if not isinstance(policy, BrokerPolicy):
        raise TypeError("policy must be a BrokerPolicy")
    policy.validate()
    canonical = canonical_origin(origin)
    if canonical not in policy.allowed_origins:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin is not in the allowlist")
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed")
    validate_path(path)
    rule = policy.route_for(method, path)
    if rule is not None:
        return rule
    if policy.method_allowed_for_path(path):
        raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed for this path")
    raise Refused(BrokerReason.ROUTE_NOT_ALLOWED, "path is not in the route allowlist")


class HttpEgressClient:
    """``http.client`` implementation of :class:`EgressClient`.

    The default factory opens a verified TLS connection.  Tests inject a plain
    ``http.client.HTTPConnection`` factory to reach a loopback mock provider.
    """

    def __init__(
        self,
        *,
        timeout_s: int,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        tls_verify: bool = True,
        connection_factory: ConnectionFactory | None = None,
    ) -> None:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s <= 0:
            raise ValueError("timeout_s must be a positive int")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise ValueError("max_response_bytes must be a positive int")
        if not isinstance(tls_verify, bool):
            raise TypeError("tls_verify must be a bool")
        self._timeout_s = timeout_s
        self._max_response_bytes = max_response_bytes
        self._tls_verify = tls_verify
        self._connection_factory = connection_factory

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        canonical = canonical_origin(origin)
        parsed = urlsplit(canonical)
        host = parsed.hostname
        if not host:  # pragma: no cover - canonical_origin guarantees a host
            raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin has no host")
        port = parsed.port or 443
        if not isinstance(method, str) or method not in ALLOWED_METHODS:
            raise Refused(BrokerReason.METHOD_NOT_ALLOWED, "method is not allowed")
        validate_path(path)
        if not isinstance(body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")
        request_headers = self._checked_headers(headers)

        connection = self._connect(host, port)
        try:
            connection.request(method, path, body=body or None, headers=request_headers)  # type: ignore[attr-defined]
            response = connection.getresponse()  # type: ignore[attr-defined]
            status = int(response.status)
            if status in REDIRECT_STATUSES:
                raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
            raw_headers = tuple(
                (str(name), str(value)) for name, value in response.getheaders()
            )
            declared = response.getheader("content-length")
            if declared is not None:
                try:
                    declared_bytes = int(declared)
                except (TypeError, ValueError) as exc:
                    raise Refused(
                        BrokerReason.RESPONSE_INVALID, "provider sent an invalid content-length"
                    ) from exc
                if declared_bytes > self._max_response_bytes:
                    raise Refused(
                        BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                    )
            payload = response.read(self._max_response_bytes + 1)
            if len(payload) > self._max_response_bytes:
                raise Refused(
                    BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling"
                )
            return EgressResponse(status=status, headers=raw_headers, body=payload)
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
            try:
                connection.close()  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - close failures are not actionable
                pass

    # -- internals --------------------------------------------------------

    def _connect(self, host: str, port: int) -> object:
        timeout = float(self._timeout_s)
        if self._connection_factory is not None:
            connection = self._connection_factory(host, port, timeout)
            if connection is None:  # pragma: no cover - defensive
                raise Refused(BrokerReason.TRANSPORT_ERROR, "connection factory returned nothing")
            return connection
        context = ssl.create_default_context()
        if not self._tls_verify:  # pragma: no cover - policy forbids this in production
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(host, port=port, timeout=timeout, context=context)

    @staticmethod
    def _checked_headers(headers: Mapping[str, str]) -> dict[str, str]:
        if not isinstance(headers, Mapping):
            raise Refused(BrokerReason.REQUEST_INVALID, "headers must be a mapping")
        checked: dict[str, str] = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise Refused(BrokerReason.REQUEST_INVALID, "headers must be strings")
            if "\r" in name or "\n" in name or "\x00" in name or "\r" in value or "\n" in value:
                raise Refused(BrokerReason.REQUEST_INVALID, "header contains a forbidden character")
            checked[name] = value
        return checked


__all__ = [
    "ConnectionFactory",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressResponse",
    "HttpEgressClient",
    "MAX_PATH_CHARS",
    "REDIRECT_STATUSES",
    "validate_path",
    "validate_target",
]
