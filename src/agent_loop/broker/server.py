"""Restricted credential broker and its local mock server (A04).

Threat boundary
---------------
The broker lives in the protected domain.  It is the only component that holds
a provider credential, and the adapter can only reach it through a short-lived
unix socket that the protected supervisor creates (real socket and real key are
BLOCKED here; the mock server binds loopback HTTP for tests only).

The trust direction is strict:

* the caller is untrusted.  A request carries an origin, a method, a path, a
  bounded header subset and a JSON body.  The broker never accepts a credential
  in a header or a body field: such requests are refused with
  ``CALLER_CREDENTIAL_FIELD`` and the capability is revoked;
* the broker injects the credential itself, only into the outgoing provider
  request, after every policy check has passed;
* the caller only ever sees a sanitised, size-checked response.  Provider
  headers are filtered through an allowlist, redirects are refused and a
  response that echoes the credential is refused as ``CREDENTIAL_LEAK_BLOCKED``;
* the audit log contains capability ids, role/task/session ids, origin, method,
  path, model, status, byte counts and reason codes - never a credential value,
  a raw header, a prompt or a response body;
* budget is consumed atomically and only after the target has been validated, so
  a refused request does not silently spend the caller's allowance before the
  policy has spoken (a transport failure does spend it: the provider may have
  billed the request).

``MockBrokerServer`` is a stdlib ``ThreadingHTTPServer`` on an ephemeral
``127.0.0.1`` port.  It speaks one strict envelope and refuses unknown fields, so
it cannot be used as a generic relay.  It is test infrastructure, not a
deployment; production deployment (protected supervisor, unix socket mount,
seccomp, separate UID) is BLOCKED.  See ``README.md``.
"""

from __future__ import annotations

import base64
import binascii
import http.server
import json
import threading
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, Sequence

from .capability import Capability, CapabilityIssuer
from .egress import EgressClient, EgressResponse, REDIRECT_STATUSES, validate_target
from .errors import BrokerReason, Refused
from .policy import BrokerPolicy

#: Caller headers the adapter may send.  Everything else is refused.
CALLER_HEADER_ALLOWLIST: frozenset[str] = frozenset(
    {"accept", "content-type", "user-agent", "x-opencode-session"}
)

#: Header names that would carry (or echo) a credential; they are refused, never
#: stripped-and-forwarded, so an adapter cannot smuggle a key through the broker.
RESERVED_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "cookie",
        "set-cookie",
        "x-amz-security-token",
        "x-github-token",
        "openai-api-key",
        "anthropic-api-key",
    }
)

#: JSON body keys that look like credentials; refused wherever they appear.
RESERVED_BODY_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "api_key_id",
        "authorization",
        "access_token",
        "bearer",
        "credentials",
        "key",
        "provider_key",
        "provider_api_key",
        "api_token",
        "refresh_token",
        "secret",
        "session_token",
        "token",
        "x_api_key",
    }
)

#: Response headers the caller may see.  Everything else is dropped.
SAFE_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {"content-type", "date", "retry-after", "x-request-id"}
)

#: Refusal reasons that mean "the caller tried to exceed its mandate".
VIOLATION_REASONS: frozenset[BrokerReason] = frozenset(
    {
        BrokerReason.ORIGIN_NOT_ALLOWED,
        BrokerReason.ROUTE_NOT_ALLOWED,
        BrokerReason.METHOD_NOT_ALLOWED,
        BrokerReason.PATH_INVALID,
        BrokerReason.MODEL_NOT_ALLOWED,
        BrokerReason.HEADER_NOT_ALLOWED,
        BrokerReason.CALLER_CREDENTIAL_FIELD,
        BrokerReason.CREDENTIAL_LEAK_BLOCKED,
    }
)

MAX_CALLER_HEADERS = 16
MAX_JSON_DEPTH = 8
MAX_JSON_NODES = 512

#: Hard cap on one broker envelope; the mock server refuses larger requests.
MAX_ENVELOPE_BYTES = 4 << 20


# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProviderCredential:
    """A provider credential to inject into the outgoing request.

    The value is secret: ``__repr__`` is redacted so an accidental log or
    traceback cannot print it, and the broker never copies it into an event.
    """

    header_name: str
    header_value: str

    def __repr__(self) -> str:
        return f"ProviderCredential(header_name={self.header_name!r}, header_value='<redacted>')"


class SecretProvider(Protocol):
    """Injected source of provider credentials (synthetic in tests)."""

    def fetch(self, origin: str) -> ProviderCredential: ...


class StaticSecretProvider:
    """Deterministic in-process secret provider for tests and mocks.

    The mapping is keyed by canonical origin.  It never reads the environment,
    a file or a keychain; there is no production code path in this module that
    can obtain a real credential.
    """

    def __init__(self, credentials: Mapping[str, ProviderCredential]) -> None:
        if not isinstance(credentials, Mapping):
            raise TypeError("credentials must be a mapping")
        checked: dict[str, ProviderCredential] = {}
        for origin, credential in credentials.items():
            if not isinstance(origin, str) or not origin:
                raise ValueError("credential origin must be a non-empty string")
            if not isinstance(credential, ProviderCredential):
                raise TypeError("credentials values must be ProviderCredential")
            if not credential.header_name or not credential.header_value:
                raise ValueError("credential header name and value must be non-empty")
            checked[origin] = credential
        self._credentials = checked

    def fetch(self, origin: str) -> ProviderCredential:
        credential = self._credentials.get(origin)
        if credential is None:
            raise Refused(BrokerReason.SECRET_UNAVAILABLE, "no credential is provisioned for this origin")
        return credential


# --------------------------------------------------------------------------
# Request / response / event value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BrokerRequest:
    """Untrusted adapter request as received by the broker."""

    origin: str
    method: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""


@dataclass(frozen=True, slots=True)
class BrokerResponse:
    """Sanitised response returned to the adapter."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    remaining_requests: int


@dataclass(frozen=True, slots=True)
class BrokerEvent:
    """Audit record; never contains a credential, header value or payload."""

    sequence: int
    capability_id: str
    role: str
    task_id: str
    session_id: str
    origin: str
    method: str
    path: str
    model: str | None
    allowed: bool
    reason: BrokerReason | None
    status: int | None
    request_bytes: int
    response_bytes: int


# --------------------------------------------------------------------------
# Broker
# --------------------------------------------------------------------------


class Broker:
    """Validated, capability-bound provider egress with credential injection."""

    def __init__(
        self,
        policy: BrokerPolicy,
        issuer: CapabilityIssuer,
        secrets: SecretProvider,
        egress: EgressClient,
        *,
        revoke_on_violation: bool = True,
    ) -> None:
        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        policy.validate()
        if not isinstance(issuer, CapabilityIssuer):
            raise TypeError("issuer must be a CapabilityIssuer")
        if not hasattr(secrets, "fetch"):
            raise TypeError("secrets must implement fetch(origin)")
        if not hasattr(egress, "send"):
            raise TypeError("egress must implement send(...)")
        if not isinstance(revoke_on_violation, bool):
            raise TypeError("revoke_on_violation must be a bool")
        self._policy = policy
        self._issuer = issuer
        self._secrets = secrets
        self._egress = egress
        self._revoke_on_violation = revoke_on_violation
        self._events: list[BrokerEvent] = []
        self._sequence = 0
        self._lock = threading.Lock()

    # -- observation ------------------------------------------------------

    def events(self) -> tuple[BrokerEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def render_events(self) -> str:
        """Serialise the audit log for canary scanning; contains no secrets."""

        with self._lock:
            snapshot = list(self._events)
        return json.dumps(
            [
                {
                    "sequence": event.sequence,
                    "capability_id": event.capability_id,
                    "role": event.role,
                    "task_id": event.task_id,
                    "session_id": event.session_id,
                    "origin": event.origin,
                    "method": event.method,
                    "path": event.path,
                    "model": event.model,
                    "allowed": event.allowed,
                    "reason": event.reason.value if event.reason else None,
                    "status": event.status,
                    "request_bytes": event.request_bytes,
                    "response_bytes": event.response_bytes,
                }
                for event in snapshot
            ],
            sort_keys=True,
        )

    # -- request handling -------------------------------------------------

    def handle(self, capability: Capability, request: BrokerRequest, now: int) -> BrokerResponse:
        """Serve one provider request for a validated capability.

        Order is deliberate: capability check, target validation, request shape,
        budget consumption, credential injection, egress, response validation,
        sanitisation.

        ``now`` must come from the broker-side trusted clock (the caller of
        :meth:`handle`, i.e. the protected server).  It is never accepted from
        the adapter's payload: a caller-supplied timestamp would let an expired
        capability look fresh.

        Raises:
            Refused: with a stable :class:`BrokerReason`.
        """

        if not isinstance(request, BrokerRequest):
            raise TypeError("request must be a BrokerRequest")
        model: str | None = None
        try:
            registered = self._issuer.check(capability, now)
            validate_target(self._policy, request.origin, request.method, request.path)
            self._validate_headers(request.headers)
            model = self._validate_body(request)
            remaining = self._issuer.consume(registered, now)
            credential = self._secrets.fetch(request.origin)
            if not isinstance(credential, ProviderCredential):
                raise Refused(
                    BrokerReason.SECRET_UNAVAILABLE, "secret provider returned an invalid credential"
                )
            headers = self._egress_headers(request.headers, credential)
            response = self._egress.send(
                request.origin, request.method, request.path, headers, request.body
            )
            self._check_response(response, credential)
            sanitised = self._sanitise_headers(response.headers)
            self._record(
                registered,
                request,
                model=model,
                allowed=True,
                reason=None,
                status=response.status,
                response_bytes=len(response.body),
            )
            return BrokerResponse(
                status=response.status,
                headers=sanitised,
                body=response.body,
                remaining_requests=remaining,
            )
        except Refused as exc:
            if self._revoke_on_violation and exc.reason in VIOLATION_REASONS:
                self._issuer.revoke_silently(getattr(capability, "capability_id", ""))
            self._record_refusal(capability, request, model=model, reason=exc.reason)
            raise

    # -- validation helpers ----------------------------------------------

    def _validate_headers(self, headers: Sequence[tuple[str, str]]) -> None:
        if not isinstance(headers, (tuple, list)):
            raise Refused(BrokerReason.REQUEST_INVALID, "headers must be a sequence of pairs")
        if len(headers) > MAX_CALLER_HEADERS:
            raise Refused(BrokerReason.REQUEST_INVALID, "too many caller headers")
        seen: set[str] = set()
        for pair in headers:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise Refused(BrokerReason.REQUEST_INVALID, "header pairs must be (name, value)")
            name, value = pair
            if not isinstance(name, str) or not isinstance(value, str):
                raise Refused(BrokerReason.REQUEST_INVALID, "header names and values must be strings")
            if not name or "\r" in name or "\n" in name or "\x00" in name:
                raise Refused(BrokerReason.REQUEST_INVALID, "header name is invalid")
            if "\r" in value or "\n" in value or "\x00" in value:
                raise Refused(BrokerReason.REQUEST_INVALID, "header value is invalid")
            lowered = name.lower()
            if lowered in RESERVED_HEADER_NAMES:
                raise Refused(
                    BrokerReason.CALLER_CREDENTIAL_FIELD,
                    "caller may not supply credential headers",
                )
            if lowered in seen:
                raise Refused(BrokerReason.REQUEST_INVALID, "duplicate caller header")
            seen.add(lowered)
            if lowered not in CALLER_HEADER_ALLOWLIST:
                raise Refused(BrokerReason.HEADER_NOT_ALLOWED, f"header {lowered} is not allowed")

    def _validate_body(self, request: BrokerRequest) -> str | None:
        body = request.body
        if not isinstance(body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")
        if len(body) > self._policy.max_request_bytes:
            raise Refused(BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the byte ceiling")
        if request.method == "GET":
            if body:
                raise Refused(BrokerReason.REQUEST_INVALID, "GET requests must not carry a body")
            return None
        if not body:
            raise Refused(BrokerReason.REQUEST_INVALID, "POST requests require a JSON body")
        content_type = self._header(request.headers, "content-type")
        if content_type is not None and "application/json" not in content_type.lower():
            raise Refused(BrokerReason.REQUEST_INVALID, "POST body must be application/json")
        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Refused(BrokerReason.REQUEST_INVALID, "request body is not valid UTF-8") from exc
        try:
            payload = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise Refused(BrokerReason.REQUEST_INVALID, "request body is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise Refused(BrokerReason.REQUEST_INVALID, "request body must be a JSON object")
        self._reject_credential_fields(payload)
        model = payload.get("model")
        if not isinstance(model, str) or not model:
            raise Refused(BrokerReason.REQUEST_INVALID, "request body must name a model")
        if model not in self._policy.model_allowlist:
            raise Refused(BrokerReason.MODEL_NOT_ALLOWED, "model is not in the allowlist")
        return model

    def _reject_credential_fields(self, payload: object) -> None:
        stack: list[tuple[object, int]] = [(payload, 1)]
        nodes = 0
        while stack:
            value, depth = stack.pop()
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise Refused(BrokerReason.REQUEST_INVALID, "request body is too complex")
            if depth > MAX_JSON_DEPTH:
                raise Refused(BrokerReason.REQUEST_INVALID, "request body is nested too deeply")
            if isinstance(value, dict):
                for key, child in value.items():
                    normalised = str(key).lower().replace("-", "_")
                    if normalised in RESERVED_BODY_KEYS:
                        raise Refused(
                            BrokerReason.CALLER_CREDENTIAL_FIELD,
                            "caller may not supply credential fields in the request body",
                        )
                    stack.append((child, depth + 1))
            elif isinstance(value, list):
                for child in value:
                    stack.append((child, depth + 1))

    @staticmethod
    def _header(headers: Sequence[tuple[str, str]], name: str) -> str | None:
        for header_name, value in headers:
            if isinstance(header_name, str) and header_name.lower() == name:
                return value
        return None

    def _egress_headers(
        self, caller_headers: Sequence[tuple[str, str]], credential: ProviderCredential
    ) -> dict[str, str]:
        headers = {name: value for name, value in caller_headers}
        headers[credential.header_name] = credential.header_value
        return headers

    def _check_response(self, response: object, credential: ProviderCredential) -> None:
        if not isinstance(response, EgressResponse):
            raise Refused(BrokerReason.RESPONSE_INVALID, "egress returned an invalid response")
        if not isinstance(response.status, int) or not 100 <= response.status <= 599:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
        if response.status in REDIRECT_STATUSES:
            raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
        if not isinstance(response.body, bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider body is not bytes")
        if len(response.body) > self._policy.max_response_bytes:
            raise Refused(BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling")
        secret = credential.header_value.encode("utf-8")
        if secret and secret in response.body:
            raise Refused(
                BrokerReason.CREDENTIAL_LEAK_BLOCKED, "provider response echoed the credential"
            )
        for name, value in response.headers:
            if not isinstance(name, str) or not isinstance(value, str):
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider headers are invalid")
            if "\r" in value or "\n" in value:
                raise Refused(BrokerReason.RESPONSE_INVALID, "provider header is invalid")
            if secret and secret in value.encode("utf-8"):
                raise Refused(
                    BrokerReason.CREDENTIAL_LEAK_BLOCKED, "provider header echoed the credential"
                )

    @staticmethod
    def _sanitise_headers(headers: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
        sanitised: list[tuple[str, str]] = []
        for name, value in headers:
            lowered = name.lower()
            if lowered not in SAFE_RESPONSE_HEADERS:
                continue
            if lowered in RESERVED_HEADER_NAMES:
                continue
            sanitised.append((lowered, value))
        return tuple(sanitised)

    # -- audit ------------------------------------------------------------

    def _record(
        self,
        registered: Capability,
        request: BrokerRequest,
        *,
        model: str | None,
        allowed: bool,
        reason: BrokerReason | None,
        status: int | None,
        response_bytes: int,
    ) -> None:
        with self._lock:
            self._sequence += 1
            self._events.append(
                BrokerEvent(
                    sequence=self._sequence,
                    capability_id=registered.capability_id,
                    role=registered.role,
                    task_id=registered.task_id,
                    session_id=registered.session_id,
                    origin=request.origin,
                    method=request.method,
                    path=request.path,
                    model=model,
                    allowed=allowed,
                    reason=reason,
                    status=status,
                    request_bytes=len(request.body) if isinstance(request.body, bytes) else 0,
                    response_bytes=response_bytes,
                )
            )

    def _record_refusal(
        self,
        capability: object,
        request: BrokerRequest,
        *,
        model: str | None,
        reason: BrokerReason,
    ) -> None:
        capability_id = getattr(capability, "capability_id", "")
        role = getattr(capability, "role", "")
        task_id = getattr(capability, "task_id", "")
        session_id = getattr(capability, "session_id", "")
        with self._lock:
            self._sequence += 1
            self._events.append(
                BrokerEvent(
                    sequence=self._sequence,
                    capability_id=capability_id if isinstance(capability_id, str) else "",
                    role=role if isinstance(role, str) else "",
                    task_id=task_id if isinstance(task_id, str) else "",
                    session_id=session_id if isinstance(session_id, str) else "",
                    origin=request.origin if isinstance(request.origin, str) else "",
                    method=request.method if isinstance(request.method, str) else "",
                    path=request.path if isinstance(request.path, str) else "",
                    model=model,
                    allowed=False,
                    reason=reason,
                    status=None,
                    request_bytes=len(request.body) if isinstance(request.body, bytes) else 0,
                    response_bytes=0,
                )
            )


# --------------------------------------------------------------------------
# Local mock broker server (test infrastructure)
# --------------------------------------------------------------------------


class _EnvelopeError(Exception):
    def __init__(self, status: int, reason: BrokerReason, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.reason = reason
        self.detail = detail


class _BrokerHandler(http.server.BaseHTTPRequestHandler):
    """One strict JSON envelope in, one sanitised envelope out."""

    server_version = "A04MockBroker/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        # The broker endpoint must never write request data to a log stream.
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        self._send_json(
            405,
            {"ok": False, "reason": BrokerReason.METHOD_NOT_ALLOWED.value},
        )

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        broker: Broker = self.server.broker  # type: ignore[attr-defined]
        endpoint: str = self.server.endpoint  # type: ignore[attr-defined]
        if self.path != endpoint:
            self._send_json(404, {"ok": False, "reason": BrokerReason.ROUTE_NOT_ALLOWED.value})
            return
        try:
            now = self._trusted_now()
            envelope = self._read_envelope()
            capability, request = _decode_envelope(envelope)
        except _EnvelopeError as exc:
            self._send_json(exc.status, {"ok": False, "reason": exc.reason.value})
            return
        try:
            response = broker.handle(capability, request, now)
        except Refused as exc:
            self._send_json(403, {"ok": False, "reason": exc.reason.value})
            return
        self._send_json(
            200,
            {
                "ok": True,
                "status": response.status,
                "headers": [list(pair) for pair in response.headers],
                "body_b64": base64.b64encode(response.body).decode("ascii"),
                "remaining_requests": response.remaining_requests,
            },
        )

    # -- internals --------------------------------------------------------

    def _trusted_now(self) -> int:
        """Read the broker-side trusted clock; the adapter never supplies time."""

        clock = getattr(self.server, "clock", None)
        if not callable(clock):
            raise _EnvelopeError(500, BrokerReason.POLICY_INVALID, "trusted clock is not configured")
        value = clock()
        if isinstance(value, bool) or not isinstance(value, int):
            raise _EnvelopeError(500, BrokerReason.POLICY_INVALID, "trusted clock returned a non-int")
        return value

    def _read_envelope(self) -> object:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise _EnvelopeError(411, BrokerReason.REQUEST_INVALID, "content-length is required")
        try:
            length = int(length_header)
        except (TypeError, ValueError) as exc:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "content-length is invalid") from exc
        if length <= 0:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "content-length must be positive")
        if length > MAX_ENVELOPE_BYTES:
            raise _EnvelopeError(413, BrokerReason.REQUEST_TOO_LARGE, "envelope is too large")
        content_type = self.headers.get("Content-Type") or ""
        if content_type and "application/json" not in content_type.lower():
            raise _EnvelopeError(
                415, BrokerReason.REQUEST_INVALID, "envelope must be application/json"
            )
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "envelope is not JSON") from exc

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


_CAPABILITY_FIELDS = frozenset(
    {
        "capability_id",
        "role",
        "task_id",
        "session_id",
        "revision",
        "issued_at",
        "expires_at",
        "request_budget",
    }
)
#: Envelope fields accepted by the mock server.  Notably there is no ``now``:
#: the adapter may not supply the clock the broker uses for capability expiry.
_ENVELOPE_FIELDS = frozenset({"capability", "request"})
_REQUEST_FIELDS = frozenset({"origin", "method", "path", "headers", "body_b64"})


def _decode_envelope(envelope: object) -> tuple[Capability, BrokerRequest]:
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "envelope fields are invalid")

    capability_payload = envelope["capability"]
    if not isinstance(capability_payload, dict) or set(capability_payload) != _CAPABILITY_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "capability fields are invalid")
    for key, value in capability_payload.items():
        if key in {"issued_at", "expires_at", "request_budget"}:
            if isinstance(value, bool) or not isinstance(value, int):
                raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, f"capability.{key} must be an int")
        elif not isinstance(value, str):
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, f"capability.{key} must be a str")
    capability = Capability(
        capability_id=capability_payload["capability_id"],
        role=capability_payload["role"],
        task_id=capability_payload["task_id"],
        session_id=capability_payload["session_id"],
        revision=capability_payload["revision"],
        issued_at=capability_payload["issued_at"],
        expires_at=capability_payload["expires_at"],
        request_budget=capability_payload["request_budget"],
    )

    request_payload = envelope["request"]
    if not isinstance(request_payload, dict):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request must be a dict")
    if not set(request_payload) <= _REQUEST_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request has unknown fields")
    for required in ("origin", "method", "path"):
        if required not in request_payload:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, f"request.{required} is required")
        if not isinstance(request_payload[required], str):
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, f"request.{required} must be a str")

    headers_payload = request_payload.get("headers", {})
    if not isinstance(headers_payload, dict):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.headers must be a dict")
    headers: list[tuple[str, str]] = []
    for name, value in headers_payload.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.headers must be strings")
        headers.append((name, value))

    body = b""
    encoded = request_payload.get("body_b64", "")
    if not isinstance(encoded, str):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.body_b64 must be a str")
    if encoded:
        try:
            body = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.body_b64 is invalid") from exc

    request = BrokerRequest(
        origin=request_payload["origin"],
        method=request_payload["method"],
        path=request_payload["path"],
        headers=tuple(headers),
        body=body,
    )
    return capability, request


class MockBrokerServer:
    """Ephemeral loopback broker server used by the integration tests.

    ``clock`` is the *trusted* broker-side clock: the adapter's envelope carries
    no timestamp, so a caller cannot extend an expired capability by lying about
    the current time.
    """

    ENDPOINT = "/broker/request"

    def __init__(
        self,
        broker: Broker,
        *,
        clock: Callable[[], int],
        host: str = "127.0.0.1",
    ) -> None:
        if not isinstance(broker, Broker):
            raise TypeError("broker must be a Broker")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if host != "127.0.0.1":
            raise ValueError("the mock broker server only binds the loopback address")
        self._broker = broker
        self._clock = clock
        self._host = host
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle --------------------------------------------------------

    def start(self) -> "MockBrokerServer":
        if self._server is not None:
            raise RuntimeError("mock broker server is already running")
        server = http.server.ThreadingHTTPServer((self._host, 0), _BrokerHandler)
        server.daemon_threads = True
        server.broker = self._broker  # type: ignore[attr-defined]
        server.endpoint = self.ENDPOINT  # type: ignore[attr-defined]
        server.clock = self._clock  # type: ignore[attr-defined]
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="a04-mock-broker",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)

    def __enter__(self) -> "MockBrokerServer":
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

    # -- addressing -------------------------------------------------------

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("mock broker server is not running")
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self._host}:{self.port}{self.ENDPOINT}"


__all__ = [
    "Broker",
    "BrokerEvent",
    "BrokerRequest",
    "BrokerResponse",
    "CALLER_HEADER_ALLOWLIST",
    "MAX_ENVELOPE_BYTES",
    "MockBrokerServer",
    "ProviderCredential",
    "RESERVED_BODY_KEYS",
    "RESERVED_HEADER_NAMES",
    "SAFE_RESPONSE_HEADERS",
    "SecretProvider",
    "StaticSecretProvider",
    "VIOLATION_REASONS",
]
