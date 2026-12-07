"""Restricted credential broker and its local mock server (A04).

Threat boundary
---------------
The broker lives in the protected domain.  It is the only component that holds
a provider credential, and the adapter can only reach it through a short-lived
unix socket created by the protected supervisor (real socket and real key are
BLOCKED here; the mock server binds loopback HTTP for tests only).

The trust direction is strict:

* the caller is untrusted.  A request carries an origin, a method, a path, a
  bounded lowercase header subset and a strictly parsed JSON body.  Credentials
  supplied by the caller - in a header or anywhere in the body - are refused with
  ``CALLER_CREDENTIAL_FIELD`` and the capability is revoked unconditionally;
* the broker re-serialises the validated JSON document into one canonical form
  and forwards *that* byte string, so the provider cannot parse a different
  document than the broker validated;
* the broker injects its own credential only into the outgoing provider
  request, after every policy check has passed and after a *fresh* trusted clock
  sample has re-checked expiry atomically with budget consumption;
* the caller only ever sees a sanitised, size-checked response: provider headers
  are filtered through an allowlist, the complete 300-399 class is refused, the
  body is strictly re-parsed and canonicalised, and a response that leaks the
  credential - bare key, scheme-prefixed value, or the key inside a decoded JSON
  string - is refused as ``CREDENTIAL_LEAK_BLOCKED``;
* the audit log contains a non-authorizing correlation id plus registry-verified
  capability metadata, a policy-controlled route id, the allowlisted model and
  byte counts - never the bearer capability id, the raw caller origin/method/
  path, header values, prompts or bodies;
* the broker rejects at construction any issuer or transport whose configuration
  disagrees with its own validated policy, so a more permissive issuer cannot
  widen the budget or TTL.

``MockBrokerServer`` is a stdlib ``ThreadingHTTPServer`` on an ephemeral
``127.0.0.1`` port.  It bounds the inbound read, samples the trusted clock only
after decoding, speaks one strict envelope and refuses unknown fields, so it
cannot be used as a generic relay.  It is test infrastructure, not a deployment;
production deployment is BLOCKED.  See ``README.md``.
"""

from __future__ import annotations

import base64
import binascii
import collections
import http.server
import json
import threading
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, Sequence

from .capability import Capability, CapabilityIssuer
from .egress import (
    EgressClient,
    EgressConfig,
    EgressResponse,
    is_redirect,
    validate_target,
)
from .errors import BrokerReason, Refused
from .jsonstrict import canonical_json, iter_strings, parse_json
from .policy import BrokerPolicy
from .wire import (
    validate_request_headers,
    validate_response_headers,
    validate_secret_header_name,
)

#: Caller headers the adapter may send.  Everything else is refused.
CALLER_HEADER_ALLOWLIST: frozenset[str] = frozenset(
    {"accept", "content-type", "user-agent", "x-opencode-session"}
)

#: Header names that would carry (or echo) a credential.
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

#: Refusal reasons that mean "the caller tried to exceed its mandate".  Any of
#: them revokes the capability unconditionally (the switch is deliberately gone).
VIOLATION_REASONS: frozenset[BrokerReason] = frozenset(
    {
        BrokerReason.ORIGIN_NOT_ALLOWED,
        BrokerReason.HTTPS_REQUIRED,
        BrokerReason.ROUTE_NOT_ALLOWED,
        BrokerReason.METHOD_NOT_ALLOWED,
        BrokerReason.PATH_INVALID,
        BrokerReason.MODEL_NOT_ALLOWED,
        BrokerReason.HEADER_NOT_ALLOWED,
        BrokerReason.HEADER_INVALID,
        BrokerReason.HEADER_TOO_LARGE,
        BrokerReason.CALLER_CREDENTIAL_FIELD,
        BrokerReason.CREDENTIAL_LEAK_BLOCKED,
    }
)

MAX_EVENTS_DEFAULT = 1024
MIN_SECRET_CHARS = 8

#: Hard cap on one broker envelope; the mock server refuses larger requests.
MAX_ENVELOPE_BYTES = 4 << 20

#: Inbound read granularity and socket timeout for the mock server.
INBOUND_CHUNK_BYTES = 64 << 10
INBOUND_TIMEOUT_S = 5


# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------


def _is_printable_ascii(value: str) -> bool:
    return all(0x20 <= ord(character) <= 0x7E for character in value)


@dataclass(frozen=True, slots=True)
class ProviderCredential:
    """A provider credential: header formatting kept apart from the raw secret.

    ``secret`` is the underlying key; ``scheme`` is only the wire formatting
    (``Bearer``).  Leak checks use both the bare secret and the formatted header
    value, so a provider that echoes either spelling is caught.  ``__repr__`` is
    redacted so an accidental log or traceback cannot print either.
    """

    header_name: str
    secret: str
    scheme: str = "Bearer"

    def __post_init__(self) -> None:
        if not isinstance(self.header_name, str) or not self.header_name:
            raise ValueError("credential header_name must be a non-empty string")
        if not isinstance(self.secret, str) or len(self.secret) < MIN_SECRET_CHARS:
            raise ValueError(f"credential secret must be at least {MIN_SECRET_CHARS} characters")
        if not _is_printable_ascii(self.secret):
            raise ValueError("credential secret must be printable ASCII")
        if not isinstance(self.scheme, str) or not _is_printable_ascii(self.scheme):
            raise ValueError("credential scheme must be printable ASCII")
        validate_secret_header_name(self.header_name)

    def header_value(self) -> str:
        """The formatted header value (what the provider actually receives)."""

        return f"{self.scheme} {self.secret}".strip()

    def leak_needles(self) -> tuple[bytes, ...]:
        """Byte needles that must never appear in adapter-visible content."""

        needles = [self.secret.encode("utf-8")]
        formatted = self.header_value().encode("utf-8")
        if formatted != needles[0]:
            needles.append(formatted)
        return tuple(needles)

    def __repr__(self) -> str:
        return (
            f"ProviderCredential(header_name={self.header_name!r}, "
            f"scheme={self.scheme!r}, secret='<redacted>')"
        )


class SecretProvider(Protocol):
    """Injected source of provider credentials (synthetic in tests)."""

    def fetch(self, origin: str) -> ProviderCredential: ...


class StaticSecretProvider:
    """Deterministic in-process secret provider for tests and mocks.

    It never reads the environment, a file or a keychain; there is no code path
    in this module that can obtain a real credential.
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
    """Sanitised, canonicalised response returned to the adapter."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    remaining_requests: int


@dataclass(frozen=True, slots=True)
class BrokerEvent:
    """Audit record.

    It contains no bearer capability id and no raw caller-supplied field: the
    correlation id is a non-authorizing issuer handle, capability metadata comes
    from the broker registry, and ``route_id``/``origin``/``model`` are
    policy-controlled values (matched route pattern, allowlisted origin and
    allowlisted model).
    """

    sequence: int
    correlation_id: str
    role: str
    task_id: str
    session_id: str
    revision: str
    route_id: str | None
    origin: str | None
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
        clock: Callable[[], int],
        max_events: int = MAX_EVENTS_DEFAULT,
    ) -> None:
        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        policy.validate()
        if not isinstance(issuer, CapabilityIssuer):
            raise TypeError("issuer must be a CapabilityIssuer")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if not isinstance(max_events, int) or isinstance(max_events, bool) or max_events <= 0:
            raise ValueError("max_events must be a positive int")
        if not hasattr(secrets, "fetch"):
            raise TypeError("secrets must implement fetch(origin)")

        # A broker must not be wired to a more permissive component: the issuer
        # owns the budget/TTL and the transport owns timeout/size.  Both must
        # match this broker's validated policy, checked before any request.
        if issuer.policy != policy:
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "capability issuer was constructed under a different policy",
            )
        egress_config = getattr(egress, "config", None)
        if not callable(egress_config):
            raise Refused(BrokerReason.POLICY_INVALID, "egress client does not expose its config")
        observed = egress_config()
        if not isinstance(observed, EgressConfig) or observed != EgressConfig.from_policy(policy):
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "egress transport configuration disagrees with the broker policy",
            )
        if not hasattr(egress, "send"):
            raise TypeError("egress must implement send(...)")

        self._policy = policy
        self._issuer = issuer
        self._secrets = secrets
        self._egress = egress
        self._clock = clock
        self._events: collections.deque[BrokerEvent] = collections.deque(maxlen=max_events)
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
                    "correlation_id": event.correlation_id,
                    "role": event.role,
                    "task_id": event.task_id,
                    "session_id": event.session_id,
                    "revision": event.revision,
                    "route_id": event.route_id,
                    "origin": event.origin,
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

        Order: request shape → capability check → target validation → header and
        body validation (strict bounded JSON) → fresh-clock budget/expiry
        consumption → credential injection → egress → response validation,
        canonicalisation and leak scan → sanitisation → audit event.

        ``now`` must be a trusted broker-side sample.  Expiry is re-checked with
        a fresh clock sample at spending time, so a request cannot reach egress
        after the capability expired while it was being validated.

        Raises:
            Refused: with a stable :class:`BrokerReason`.
        """

        if not isinstance(request, BrokerRequest):
            raise TypeError("request must be a BrokerRequest")
        registered: Capability | None = None
        model: str | None = None
        try:
            self._validate_request_shape(request)
            if isinstance(now, bool) or not isinstance(now, int):
                raise Refused(BrokerReason.REQUEST_INVALID, "trusted time must be an int")
            registered = self._issuer.check(capability, now)
            target = validate_target(self._policy, request.origin, request.method, request.path)
            headers = validate_request_headers(
                request.headers,
                allowlist=CALLER_HEADER_ALLOWLIST,
                reserved=RESERVED_HEADER_NAMES,
            )
            model, canonical_body = self._validate_body(request, headers)
            fresh_now = self._now()
            remaining = self._issuer.consume(registered, max(now, fresh_now))
            credential = self._secrets.fetch(target.origin)
            if not isinstance(credential, ProviderCredential):
                raise Refused(
                    BrokerReason.SECRET_UNAVAILABLE, "secret provider returned an invalid credential"
                )
            egress_headers = self._egress_headers(headers, credential)
            response = self._egress.send(
                target.origin, target.method, target.path, egress_headers, canonical_body
            )
            canonical_response, sanitised = self._check_response(response, credential)
            self._record_allowed(
                registered,
                target_id=target.rule.route_id(),
                origin=target.origin,
                model=model,
                status=response.status,
                request_bytes=len(canonical_body),
                response_bytes=len(canonical_response),
            )
            return BrokerResponse(
                status=response.status,
                headers=sanitised,
                body=canonical_response,
                remaining_requests=remaining,
            )
        except Refused as exc:
            if exc.reason in VIOLATION_REASONS and isinstance(capability, Capability):
                self._issuer.revoke_silently(capability.capability_id)
            self._record_refusal(registered, capability, exc.reason)
            raise

    # -- validation helpers ----------------------------------------------

    @staticmethod
    def _validate_request_shape(request: BrokerRequest) -> None:
        if not isinstance(request.origin, str) or not isinstance(request.method, str):
            raise Refused(BrokerReason.REQUEST_INVALID, "origin and method must be strings")
        if not isinstance(request.path, str):
            raise Refused(BrokerReason.REQUEST_INVALID, "path must be a string")
        if not isinstance(request.headers, (tuple, list)):
            raise Refused(BrokerReason.REQUEST_INVALID, "headers must be a sequence of pairs")
        if not isinstance(request.body, bytes):
            raise Refused(BrokerReason.REQUEST_INVALID, "body must be bytes")

    def _validate_body(
        self, request: BrokerRequest, headers: Sequence[tuple[str, str]]
    ) -> tuple[str | None, bytes]:
        body = request.body
        if len(body) > self._policy.max_request_bytes:
            raise Refused(BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the byte ceiling")
        if request.method == "GET":
            if body:
                raise Refused(BrokerReason.REQUEST_INVALID, "GET requests must not carry a body")
            return None, b""
        if not body:
            raise Refused(BrokerReason.REQUEST_INVALID, "POST requests require a JSON body")
        content_type = self._header(headers, "content-type")
        if content_type is not None:
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                raise Refused(BrokerReason.REQUEST_INVALID, "POST body must be application/json")
        payload = parse_json(
            body, reason=BrokerReason.REQUEST_INVALID, max_bytes=self._policy.max_request_bytes
        )
        if not isinstance(payload, dict):
            raise Refused(BrokerReason.REQUEST_INVALID, "request body must be a JSON object")
        self._reject_credential_fields(payload)
        model = payload.get("model")
        if not isinstance(model, str) or not model:
            raise Refused(BrokerReason.REQUEST_INVALID, "request body must name a model")
        if model not in self._policy.model_allowlist:
            raise Refused(BrokerReason.MODEL_NOT_ALLOWED, "model is not in the allowlist")
        canonical = canonical_json(payload, reason=BrokerReason.REQUEST_INVALID)
        if len(canonical) > self._policy.max_request_bytes:
            raise Refused(BrokerReason.REQUEST_TOO_LARGE, "canonical request exceeds the byte ceiling")
        return model, canonical

    @staticmethod
    def _reject_credential_fields(payload: object) -> None:
        stack: list[object] = [payload]
        while stack:
            value = stack.pop()
            if isinstance(value, dict):
                for key, child in value.items():
                    normalised = str(key).lower().replace("-", "_")
                    if normalised in RESERVED_BODY_KEYS:
                        raise Refused(
                            BrokerReason.CALLER_CREDENTIAL_FIELD,
                            "caller may not supply credential fields in the request body",
                        )
                    stack.append(child)
            elif isinstance(value, list):
                stack.extend(value)

    @staticmethod
    def _header(headers: Sequence[tuple[str, str]], name: str) -> str | None:
        for header_name, value in headers:
            if header_name == name:
                return value
        return None

    def _egress_headers(
        self, caller_headers: Sequence[tuple[str, str]], credential: ProviderCredential
    ) -> dict[str, str]:
        headers = {name: value for name, value in caller_headers}
        headers[credential.header_name.lower()] = credential.header_value()
        return headers

    def _check_response(
        self, response: object, credential: ProviderCredential
    ) -> tuple[bytes, tuple[tuple[str, str], ...]]:
        if not isinstance(response, EgressResponse):
            raise Refused(BrokerReason.RESPONSE_INVALID, "egress returned an invalid response")
        if isinstance(response.status, bool) or not isinstance(response.status, int):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
        if not 100 <= response.status <= 599:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider status is invalid")
        if is_redirect(response.status):
            raise Refused(BrokerReason.REDIRECT_NOT_ALLOWED, "provider returned a redirect")
        if not isinstance(response.body, bytes):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider body is not bytes")
        if len(response.body) > self._policy.max_response_bytes:
            raise Refused(BrokerReason.RESPONSE_TOO_LARGE, "provider response exceeds the byte ceiling")
        headers = validate_response_headers(response.headers)

        parsed = parse_json(
            response.body,
            reason=BrokerReason.RESPONSE_INVALID,
            max_bytes=self._policy.max_response_bytes,
        )
        canonical = canonical_json(parsed, reason=BrokerReason.RESPONSE_INVALID)
        if len(canonical) > self._policy.max_response_bytes:
            raise Refused(BrokerReason.RESPONSE_TOO_LARGE, "canonical response exceeds the byte ceiling")

        self._reject_credential_leak(credential, raw_body=response.body, parsed=parsed, headers=headers)
        sanitised = tuple(
            (name, value) for name, value in headers if name in SAFE_RESPONSE_HEADERS
        )
        return canonical, sanitised

    def _reject_credential_leak(
        self,
        credential: ProviderCredential,
        *,
        raw_body: bytes,
        parsed: object,
        headers: Sequence[tuple[str, str]],
    ) -> None:
        needles = credential.leak_needles()
        if any(needle in raw_body for needle in needles):
            raise Refused(
                BrokerReason.CREDENTIAL_LEAK_BLOCKED, "provider response echoed the credential"
            )
        for text in iter_strings(parsed):
            encoded = text.encode("utf-8", errors="ignore")
            if any(needle in encoded for needle in needles):
                raise Refused(
                    BrokerReason.CREDENTIAL_LEAK_BLOCKED,
                    "provider response echoed the credential in a decoded field",
                )
        for _name, value in headers:
            encoded = value.encode("utf-8", errors="ignore")
            if any(needle in encoded for needle in needles):
                raise Refused(
                    BrokerReason.CREDENTIAL_LEAK_BLOCKED,
                    "provider header echoed the credential",
                )

    def _now(self) -> int:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, int):
            raise Refused(BrokerReason.POLICY_INVALID, "trusted clock returned a non-int value")
        return value

    # -- audit ------------------------------------------------------------

    def _registry_metadata(
        self, registered: Capability | None, capability: object
    ) -> tuple[str, str, str, str, str]:
        """Return ``(correlation_id, role, task_id, session_id, revision)``.

        Metadata comes only from the issuer registry.  A claim that is not in the
        registry contributes nothing, so unverified caller fields never reach the
        audit log.
        """

        if registered is not None:
            try:
                correlation = self._issuer.correlation_for(registered)
            except Refused:  # pragma: no cover - registry entry disappeared
                correlation = ""
            return (correlation, registered.role, registered.task_id, registered.session_id, registered.revision)
        if isinstance(capability, Capability):
            try:
                correlation = self._issuer.correlation_for(capability)
            except Refused:
                return ("", "", "", "", "")
            # The claim was found in the registry, so its metadata is verified.
            return (correlation, capability.role, capability.task_id, capability.session_id, capability.revision)
        return ("", "", "", "", "")

    def _record_allowed(
        self,
        registered: Capability,
        *,
        target_id: str,
        origin: str,
        model: str | None,
        status: int,
        request_bytes: int,
        response_bytes: int,
    ) -> None:
        correlation = self._issuer.correlation_for(registered)
        with self._lock:
            self._sequence += 1
            self._events.append(
                BrokerEvent(
                    sequence=self._sequence,
                    correlation_id=correlation,
                    role=registered.role,
                    task_id=registered.task_id,
                    session_id=registered.session_id,
                    revision=registered.revision,
                    route_id=target_id,
                    origin=origin,
                    model=model,
                    allowed=True,
                    reason=None,
                    status=status if isinstance(status, int) else None,
                    request_bytes=request_bytes,
                    response_bytes=response_bytes,
                )
            )

    def _record_refusal(
        self, registered: Capability | None, capability: object, reason: BrokerReason
    ) -> None:
        correlation, role, task_id, session_id, revision = self._registry_metadata(
            registered, capability
        )
        with self._lock:
            self._sequence += 1
            self._events.append(
                BrokerEvent(
                    sequence=self._sequence,
                    correlation_id=correlation,
                    role=role,
                    task_id=task_id,
                    session_id=session_id,
                    revision=revision,
                    route_id=None,
                    origin=None,
                    model=None,
                    allowed=False,
                    reason=reason,
                    status=None,
                    request_bytes=0,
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
    timeout = INBOUND_TIMEOUT_S

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        # The broker endpoint must never write request data to a log stream.
        return

    def handle_error(self, request: object, client_address: object) -> None:  # noqa: D401
        # Never print a traceback that could contain request data.
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        self._send_json(405, {"ok": False, "reason": BrokerReason.METHOD_NOT_ALLOWED.value})

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        broker: Broker = self.server.broker  # type: ignore[attr-defined]
        endpoint: str = self.server.endpoint  # type: ignore[attr-defined]
        if self.path != endpoint:
            self._send_json(404, {"ok": False, "reason": BrokerReason.ROUTE_NOT_ALLOWED.value})
            return
        try:
            envelope = self._read_envelope()
            capability, request = _decode_envelope(envelope)
            # Trusted time is sampled only after the caller-controlled body has
            # been read and decoded, then re-checked at spending time by Broker.
            now = self._trusted_now()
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
        if content_type:
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                raise _EnvelopeError(415, BrokerReason.REQUEST_INVALID, "envelope must be application/json")
        raw = self._read_bounded(length)
        try:
            return parse_json(raw, reason=BrokerReason.REQUEST_INVALID, max_bytes=MAX_ENVELOPE_BYTES)
        except Refused as exc:
            raise _EnvelopeError(400, exc.reason, exc.detail) from exc

    def _read_bounded(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(remaining, INBOUND_CHUNK_BYTES))
            except TimeoutError as exc:
                raise _EnvelopeError(408, BrokerReason.TIMEOUT, "inbound read timed out") from exc
            if not chunk:
                raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "inbound body ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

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
    capability = Capability(**capability_payload)  # type: ignore[arg-type]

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
    the current time.  The inbound body read is bounded and has a socket timeout.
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
    "INBOUND_TIMEOUT_S",
    "MAX_ENVELOPE_BYTES",
    "MAX_EVENTS_DEFAULT",
    "MIN_SECRET_CHARS",
    "MockBrokerServer",
    "ProviderCredential",
    "RESERVED_BODY_KEYS",
    "RESERVED_HEADER_NAMES",
    "SAFE_RESPONSE_HEADERS",
    "SecretProvider",
    "StaticSecretProvider",
    "VIOLATION_REASONS",
]
