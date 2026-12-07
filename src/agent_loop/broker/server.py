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
  request, after every policy check has passed and after the issuer has sampled
  a *fresh* trusted clock inside its budget lock (a stale timestamp cannot
  extend a capability);
* the caller only ever sees a sanitised, size-checked response: provider framing
  is validated (singleton/length/transfer-coding/EOF), the complete 300-399 class
  is refused, the body is strictly re-parsed and canonicalised, and a response
  that leaks the credential - in the raw bytes, a decoded JSON string, a
  provider header, or the exact canonical bytes handed to the adapter - is
  refused as ``CREDENTIAL_LEAK_BLOCKED``;
* audit events contain a non-authorizing correlation id and metadata taken only
  from the issuer registry record, plus policy-controlled route id/origin/model
  and byte counts.  No caller-supplied claim field, raw origin/method/path,
  header value, prompt or body ever reaches an event - including refusals;
* the broker rejects at construction any issuer or transport whose configuration
  disagrees with its own validated policy.

``MockBrokerServer`` is a stdlib ``ThreadingHTTPServer`` on an ephemeral
``127.0.0.1`` port.  It validates HTTP framing before touching the decoder
(one strict ``Content-Length``, one JSON ``Content-Type``, no
``Transfer-Encoding``), bounds the inbound read with an absolute monotonic
deadline, samples the trusted clock only after decoding, and bounds the
``body_b64`` field by the configured request policy rather than a generic JSON
string ceiling.  Framing errors close the connection.  It is test
infrastructure, not a deployment; production deployment is BLOCKED.
"""

from __future__ import annotations

import base64
import binascii
import collections
import http.server
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, Sequence

from .capability import Capability, CapabilityIssuer, CapabilityRecord
from .egress import (
    EgressClient,
    EgressConfig,
    EgressResponse,
    TransportAttestation,
    is_redirect,
    validate_target,
)
from .errors import BrokerReason, Refused
from .jsonstrict import canonical_json, iter_strings, parse_json
from .policy import BrokerPolicy
from .wire import (
    validate_request_headers,
    validate_response_framing,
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
        BrokerReason.REQUEST_TOO_LARGE,
    }
)

MAX_EVENTS_DEFAULT = 1024
MIN_SECRET_CHARS = 8

#: Hard cap on one broker envelope; the mock server refuses larger requests.
MAX_ENVELOPE_BYTES = 4 << 20

#: Generic ceiling for envelope fields other than the base64 body.
MAX_ENVELOPE_FIELD_CHARS = 512

#: Inbound read granularity and absolute inbound deadline for the mock server.
INBOUND_CHUNK_BYTES = 64 << 10
INBOUND_TIMEOUT_S = 5

_CONTENT_LENGTH = re.compile(r"(0|[1-9][0-9]{0,17})")


# --------------------------------------------------------------------------
# Credentials
# --------------------------------------------------------------------------


def _is_printable_ascii(value: str) -> bool:
    return all(0x20 <= ord(character) <= 0x7E for character in value)


@dataclass(frozen=True, slots=True)
class ProviderCredential:
    """A provider credential: header formatting kept apart from the raw secret.

    ``secret`` is the underlying key; ``scheme`` is only the wire formatting
    (``Bearer``).  The wire form is built without trimming or re-spacing, so the
    bytes sent to the provider are exactly the bytes the leak scanner looks for.
    Leading/trailing whitespace in either field is refused instead of silently
    changed, and ``__repr__`` is redacted.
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
        if self.secret != self.secret.strip(" \t"):
            raise ValueError("credential secret must not carry leading/trailing whitespace")
        if not isinstance(self.scheme, str) or not self.scheme:
            raise ValueError("credential scheme must be a non-empty string")
        if not _is_printable_ascii(self.scheme) or any(
            character in " \t" for character in self.scheme
        ):
            raise ValueError("credential scheme must be a single printable token")
        validate_secret_header_name(self.header_name)

    def header_value(self) -> str:
        """The exact wire value sent to the provider (never trimmed)."""

        return f"{self.scheme} {self.secret}"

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

    It contains no bearer capability id and no caller-supplied field of any kind:
    the correlation id and the role/task/session/revision values come from the
    issuer registry record only, and ``route_id``/``origin``/``model`` are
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


class InboundTimeout(RuntimeError):
    """The inbound request did not complete inside the absolute deadline."""


class InboundProtocolError(RuntimeError):
    """The inbound request framing is malformed (premature EOF, bad length)."""


def read_bounded_body(
    *,
    length: int,
    read_once: Callable[[int], bytes],
    set_timeout: Callable[[float], None],
    monotonic: Callable[[], float],
    timeout_s: float,
    chunk: int = INBOUND_CHUNK_BYTES,
) -> bytes:
    """Read exactly ``length`` bytes under one absolute monotonic deadline.

    Progress inside a single blocking read cannot extend the deadline: the
    elapsed time is checked after every read, not only before it.
    """

    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("length must be a non-negative int")
    deadline = monotonic() + timeout_s
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        left = deadline - monotonic()
        if left <= 0:
            raise InboundTimeout("inbound read exceeded the deadline")
        set_timeout(max(left, 0.001))
        try:
            data = read_once(min(remaining, chunk))
        except TimeoutError as exc:
            raise InboundTimeout("inbound read timed out") from exc
        if not data:
            raise InboundProtocolError("inbound body ended before its declared length")
        chunks.append(data)
        remaining -= len(data)
        if monotonic() >= deadline:
            raise InboundTimeout("inbound read outlived the deadline during a single read")
    return b"".join(chunks)


def _content_length_limit_ok(raw: str) -> bool:
    return _CONTENT_LENGTH.fullmatch(raw) is not None


def _base64_chars_for(byte_limit: int) -> int:
    return 4 * ((byte_limit + 2) // 3)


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
        allow_mock_egress: bool = False,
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
        if not isinstance(allow_mock_egress, bool):
            raise TypeError("allow_mock_egress must be a bool")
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
        mode_fn = getattr(egress, "mode", None)
        if not callable(mode_fn):
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "egress client must expose an explicit transport mode",
            )
        egress_mode = mode_fn()
        if not isinstance(egress_mode, str) or egress_mode not in {"tls", "mock"}:
            raise Refused(BrokerReason.POLICY_INVALID, "egress reports an unknown transport mode")
        attestation_fn = getattr(egress, "transport_attestation", None)
        if not callable(attestation_fn):
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "egress client must expose an explicit transport attestation",
            )
        attestation = attestation_fn()
        if not isinstance(attestation, TransportAttestation):
            raise Refused(
                BrokerReason.POLICY_INVALID, "egress transport attestation is malformed"
            )
        if attestation.mode != egress_mode:
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "egress transport mode and attestation disagree",
            )
        if egress_mode == "tls":
            # Production TLS must be explicit: verified certificates/hostname on
            # an internally owned context.  There is no "assume TLS" default.
            if attestation.tls_verified is not True or attestation.context_owned is not True:
                raise Refused(
                    BrokerReason.POLICY_INVALID,
                    "production egress must attest verified, internally owned TLS context",
                )
        else:
            if attestation.tls_verified is not False or attestation.context_owned is not False:
                raise Refused(
                    BrokerReason.POLICY_INVALID,
                    "mock egress must attest that it is not TLS",
                )
            if not allow_mock_egress:
                raise Refused(
                    BrokerReason.POLICY_INVALID,
                    "non-TLS egress requires an explicit test-only opt-in",
                )

        self._policy = policy
        self._issuer = issuer
        self._secrets = secrets
        self._egress = egress
        self._clock = clock
        self._events: collections.deque[BrokerEvent] = collections.deque(maxlen=max_events)
        self._sequence = 0
        self._lock = threading.Lock()

    @property
    def policy(self) -> BrokerPolicy:
        """The validated policy this broker enforces (read-only)."""

        return self._policy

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

        Order: request shape → capability check (registry record) → target
        validation → header and body validation (strict bounded JSON) →
        budget/expiry consumption with a fresh trusted clock sampled inside the
        issuer lock → credential injection → egress → response validation,
        canonicalisation and leak scan → sanitisation → audit event.

        ``now`` must be a trusted broker-side sample; expiry is re-checked with a
        fresh sample, so a request cannot reach egress after the capability
        expired while it was being validated or waiting for the budget lock.

        Raises:
            Refused: with a stable :class:`BrokerReason`.
        """

        if not isinstance(request, BrokerRequest):
            raise TypeError("request must be a BrokerRequest")
        registered: CapabilityRecord | None = None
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
            remaining = self._issuer.consume(registered, now, clock=self._clock)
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
                route_id=target.rule.route_id(),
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
            if exc.reason in VIOLATION_REASONS:
                self._revoke_after_violation(capability)
            self._record_refusal(capability, exc.reason)
            raise

    def precheck(self, capability: Capability, now: int) -> CapabilityRecord:
        """Authenticate a claim without consuming budget.

        The mock envelope uses this before decoding a body it may refuse for
        policy size, so a 413 is only returned for an authenticated claim and
        the broker's normal revocation rule can still be applied.
        """

        if isinstance(now, bool) or not isinstance(now, int):
            raise Refused(BrokerReason.REQUEST_INVALID, "trusted time must be an int")
        return self._issuer.check(capability, now)

    def note_violation(self, capability: object, reason: BrokerReason) -> None:
        """Revoke (when policy requires it) and audit a pre-handle violation."""

        if not isinstance(reason, BrokerReason):
            raise TypeError("reason must be a BrokerReason")
        if reason in VIOLATION_REASONS:
            self._revoke_after_violation(capability)
        self._record_refusal(capability, reason)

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
        # Re-validate framing at the broker boundary as well: the broker never
        # trusts that an injected transport did it, and it compares the declared
        # length with the body it actually received.
        framing = validate_response_framing(headers)
        if framing.length is not None and len(response.body) != framing.length:
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                "provider body length disagrees with its declared content-length",
            )

        parsed = parse_json(
            response.body,
            reason=BrokerReason.RESPONSE_INVALID,
            max_bytes=self._policy.max_response_bytes,
        )
        canonical = canonical_json(parsed, reason=BrokerReason.RESPONSE_INVALID)
        if len(canonical) > self._policy.max_response_bytes:
            raise Refused(BrokerReason.RESPONSE_TOO_LARGE, "canonical response exceeds the byte ceiling")

        self._reject_credential_leak(
            credential,
            raw_body=response.body,
            parsed=parsed,
            headers=headers,
            canonical=canonical,
        )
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
        canonical: bytes,
    ) -> None:
        needles = credential.leak_needles()
        if any(needle in raw_body for needle in needles):
            raise Refused(
                BrokerReason.CREDENTIAL_LEAK_BLOCKED, "provider response echoed the credential"
            )
        # The exact canonical bytes handed to the adapter must be clean too.
        if any(needle in canonical for needle in needles):
            raise Refused(
                BrokerReason.CREDENTIAL_LEAK_BLOCKED,
                "canonical response would expose the credential",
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

    # -- audit ------------------------------------------------------------

    def _revoke_after_violation(self, capability: object) -> None:
        if not isinstance(capability, Capability):
            return
        capability_id = capability.capability_id
        if isinstance(capability_id, str):
            self._issuer.revoke_silently(capability_id)

    @staticmethod
    def _registry_metadata(
        record: CapabilityRecord | None,
    ) -> tuple[str, str, str, str, str]:
        if record is None:
            return ("", "", "", "", "")
        capability = record.capability
        return (
            record.correlation_id,
            capability.role,
            capability.task_id,
            capability.session_id,
            capability.revision,
        )

    def _record_allowed(
        self,
        record: CapabilityRecord,
        *,
        route_id: str,
        origin: str,
        model: str | None,
        status: int,
        request_bytes: int,
        response_bytes: int,
    ) -> None:
        correlation, role, task_id, session_id, revision = self._registry_metadata(record)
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
                    route_id=route_id,
                    origin=origin,
                    model=model,
                    allowed=True,
                    reason=None,
                    status=status,
                    request_bytes=request_bytes,
                    response_bytes=response_bytes,
                )
            )

    def _record_refusal(self, capability: object, reason: BrokerReason) -> None:
        """Audit a refusal using registry metadata only.

        The caller's claim fields are never copied into the event: a known
        capability id is used purely as a registry lookup key, and an unknown or
        malformed id contributes nothing.  This also covers the
        ``CAPABILITY_MISMATCH`` branch, where the claim's role/task/session/
        revision values are attacker-chosen.
        """

        lookup_id = (
            capability.capability_id
            if isinstance(capability, Capability) and isinstance(capability.capability_id, str)
            else None
        )
        record = self._issuer.record_for(lookup_id)
        correlation, role, task_id, session_id, revision = self._registry_metadata(record)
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


class _InboundReader:
    """Unbuffered, absolute-deadline request reader for the mock endpoint.

    ``BaseHTTPRequestHandler`` parses the request line and headers itself before
    ``do_POST`` runs.  Its reads use an inactivity timeout per socket operation,
    so incremental header input can keep a handler alive past the inbound
    deadline.  This reader starts one absolute monotonic deadline at the first
    byte of the request and recomputes the remaining budget before every
    underlying ``recv``, covering the request line, every header line and the
    envelope body with the same deadline.
    """

    def __init__(
        self,
        connection: socket.socket,
        monotonic: Callable[[], float],
        timeout_s: float,
    ) -> None:
        self._connection = connection
        self._monotonic = monotonic
        self._timeout_s = timeout_s
        self._deadline: float | None = None

    def reset_deadline(self) -> None:
        self._deadline = None

    def _recv(self, size: int) -> bytes:
        deadline = self._deadline
        if deadline is None:
            self._connection.settimeout(self._timeout_s)
            data = self._connection.recv(size)
            if data:
                self._deadline = self._monotonic() + self._timeout_s
            return data
        left = deadline - self._monotonic()
        if left <= 0:
            raise TimeoutError("inbound request exceeded the absolute deadline")
        self._connection.settimeout(left)
        data = self._connection.recv(size)
        if self._monotonic() >= deadline:
            raise TimeoutError("inbound request outlived the absolute deadline")
        return data

    def readline(self, limit: int = -1) -> bytes:
        maximum = limit if isinstance(limit, int) and limit > 0 else 65537
        data = bytearray()
        while len(data) < maximum:
            chunk = self._recv(1)
            if not chunk:
                break
            data += chunk
            if chunk == b"\n":
                break
        return bytes(data)

    def read(self, size: int = -1) -> bytes:
        if not isinstance(size, int) or size < 0:
            raise ValueError("bounded read size is required")
        return self._recv(size)

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def close(self) -> None:  # pragma: no cover - connection handled by server
        return


class _BrokerHandler(http.server.BaseHTTPRequestHandler):
    """One strict JSON envelope in, one sanitised envelope out."""

    server_version = "A04MockBroker/1.0"
    protocol_version = "HTTP/1.1"
    timeout = INBOUND_TIMEOUT_S

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        # The broker endpoint must never write request data to a log stream.
        return

    def handle_error(self, request: object, client_address: object) -> None:
        # Never print a traceback that could contain request data.
        return

    def setup(self) -> None:
        super().setup()
        # Replace the stdlib buffered reader with one absolute-deadline reader;
        # the request line and headers are then covered before do_POST runs.
        try:
            self.rfile.close()
        except Exception:  # pragma: no cover - defensive
            pass
        self.rfile = _InboundReader(  # type: ignore[assignment]
            self.connection, self.server.monotonic, INBOUND_TIMEOUT_S  # type: ignore[attr-defined]
        )

    def handle_one_request(self) -> None:
        # The stdlib dispatcher swallows parsing timeouts. Keep the request
        # line limit and parser, but handle read timeouts at this boundary.
        self.rfile.reset_deadline()
        self.requestline = ""
        self.request_version = self.protocol_version
        self.command = None
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.send_error(414)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
        except TimeoutError:
            self.close_connection = True
            try:
                self.connection.settimeout(INBOUND_TIMEOUT_S)
                self._send_json(408, {"ok": False, "reason": BrokerReason.TIMEOUT.value})
            except OSError:
                pass
            return

        try:
            method = getattr(self, "do_" + self.command, None)
            if method is None:
                self.send_error(501, "Unsupported method")
                return
            method()
            self.wfile.flush()
        except TimeoutError:
            self.close_connection = True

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
            capability = _decode_capability(envelope)
            # Trusted time is sampled only after the caller-controlled body has
            # been read and decoded; the issuer samples again inside its lock.
            now = self._trusted_now()
        except _EnvelopeError as exc:
            self._send_json(exc.status, {"ok": False, "reason": exc.reason.value})
            return
        try:
            broker.precheck(capability, now)
        except Refused as exc:
            self._send_json(403, {"ok": False, "reason": exc.reason.value})
            return
        try:
            request = _decode_request(
                envelope, max_body_bytes=broker.policy.max_request_bytes
            )
        except _EnvelopeError as exc:
            if exc.reason is BrokerReason.REQUEST_TOO_LARGE:
                # A policy-size violation by an authenticated capability follows
                # the normal broker revocation rule even though Broker.handle
                # never sees the oversized body.
                broker.note_violation(capability, BrokerReason.REQUEST_TOO_LARGE)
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

    def _framing_error(self, status: int, reason: BrokerReason, detail: str) -> _EnvelopeError:
        self.close_connection = True
        return _EnvelopeError(status, reason, detail)

    def _read_envelope(self) -> object:
        defects = getattr(self.headers, "defects", ()) or ()
        if defects:
            # The stdlib parser can omit malformed header lines from the parsed
            # list; those defects must never influence framing classification.
            raise self._framing_error(
                400, BrokerReason.REQUEST_INVALID, "inbound headers are malformed"
            )
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise self._framing_error(
                400, BrokerReason.REQUEST_INVALID, "exactly one content-length is required"
            )
        raw_length = lengths[0]
        if not _content_length_limit_ok(raw_length):
            raise self._framing_error(400, BrokerReason.REQUEST_INVALID, "content-length is invalid")
        length = int(raw_length)
        if length <= 0:
            raise self._framing_error(400, BrokerReason.REQUEST_INVALID, "content-length must be positive")
        if length > MAX_ENVELOPE_BYTES:
            raise self._framing_error(413, BrokerReason.REQUEST_TOO_LARGE, "envelope is too large")
        if self.headers.get_all("Transfer-Encoding"):
            raise self._framing_error(
                400, BrokerReason.REQUEST_INVALID, "transfer-encoding is not supported"
            )
        content_types = self.headers.get_all("Content-Type") or []
        if len(content_types) != 1:
            raise self._framing_error(
                415, BrokerReason.REQUEST_INVALID, "exactly one content-type is required"
            )
        media_type = content_types[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise self._framing_error(415, BrokerReason.REQUEST_INVALID, "content-type must be JSON")
        raw = self._read_bounded(length)
        failure: tuple[BrokerReason, str] | None = None
        parsed: object = None
        try:
            parsed = parse_json(
                raw,
                reason=BrokerReason.REQUEST_INVALID,
                max_bytes=MAX_ENVELOPE_BYTES,
                max_string_chars=_base64_chars_for(MAX_ENVELOPE_BYTES) + MAX_ENVELOPE_FIELD_CHARS,
                key_limit_exempt_path=("request", "headers"),
            )
        except Refused as exc:
            failure = (exc.reason, exc.detail)
        if failure is not None:
            raise self._framing_error(400, *failure)
        return parsed

    def _read_bounded(self, length: int) -> bytes:
        monotonic = self.server.monotonic  # type: ignore[attr-defined]
        reader = getattr(self.rfile, "read1", None)
        if not callable(reader):
            reader = self.rfile.read
        try:
            return read_bounded_body(
                length=length,
                read_once=reader,
                set_timeout=lambda seconds: self.connection.settimeout(seconds),
                monotonic=monotonic,
                timeout_s=INBOUND_TIMEOUT_S,
            )
        except InboundTimeout as exc:
            raise self._framing_error(408, BrokerReason.TIMEOUT, "inbound read timed out") from exc
        except InboundProtocolError as exc:
            raise self._framing_error(400, BrokerReason.REQUEST_INVALID, str(exc)) from exc

    def _trusted_now(self) -> int:
        clock = getattr(self.server, "clock", None)
        if not callable(clock):
            raise _EnvelopeError(500, BrokerReason.POLICY_INVALID, "trusted clock is not configured")
        value = clock()
        if isinstance(value, bool) or not isinstance(value, int):
            raise _EnvelopeError(500, BrokerReason.POLICY_INVALID, "trusted clock returned a non-int")
        return value

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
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


def _decode_capability(envelope: object) -> Capability:
    """Decode only the structurally valid capability claim (used before auth)."""

    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "envelope fields are invalid")
    capability_payload = envelope["capability"]
    if not isinstance(capability_payload, dict) or set(capability_payload) != _CAPABILITY_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "capability fields are invalid")
    for key, value in capability_payload.items():
        if key in {"issued_at", "expires_at", "request_budget"}:
            if isinstance(value, bool) or not isinstance(value, int):
                raise _EnvelopeError(
                    400, BrokerReason.REQUEST_INVALID, f"capability.{key} must be an int"
                )
        else:
            if not isinstance(value, str) or len(value) > MAX_ENVELOPE_FIELD_CHARS:
                raise _EnvelopeError(
                    400, BrokerReason.REQUEST_INVALID, f"capability.{key} must be a short string"
                )
    return Capability(**capability_payload)  # type: ignore[arg-type]


def _decode_request(envelope: object, *, max_body_bytes: int) -> BrokerRequest:
    """Decode the untrusted request after the claim has been authenticated."""

    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "envelope fields are invalid")
    request_payload = envelope["request"]
    if not isinstance(request_payload, dict):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request must be a dict")
    if not set(request_payload) <= _REQUEST_FIELDS:
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request has unknown fields")
    for required in ("origin", "method", "path"):
        if required not in request_payload:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, f"request.{required} is required")
        value = request_payload[required]
        if not isinstance(value, str) or len(value) > MAX_ENVELOPE_FIELD_CHARS:
            raise _EnvelopeError(
                400, BrokerReason.REQUEST_INVALID, f"request.{required} must be a short string"
            )

    headers_payload = request_payload.get("headers", {})
    if not isinstance(headers_payload, dict):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.headers must be a dict")
    headers: list[tuple[str, str]] = []
    for name, value in headers_payload.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.headers must be strings")
        # The broker validates header grammar and byte ceilings after
        # authentication, where size violations trigger revocation and audit.
        headers.append((name, value))

    encoded = request_payload.get("body_b64", "")
    if not isinstance(encoded, str):
        raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.body_b64 must be a str")
    # Encoded allocation ceiling: refuse before decoding anything oversized.
    if len(encoded) > _base64_chars_for(max_body_bytes):
        raise _EnvelopeError(413, BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the policy limit")
    body = b""
    if encoded:
        decoded_body: bytes | None = None
        try:
            decoded_body = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            decoded_body = None
        if decoded_body is None:
            raise _EnvelopeError(400, BrokerReason.REQUEST_INVALID, "request.body_b64 is invalid")
        body = decoded_body
        # Decoded policy ceiling: a padding-identical encoding can still decode
        # one byte past the policy limit, so both checks are required.
        if len(body) > max_body_bytes:
            raise _EnvelopeError(413, BrokerReason.REQUEST_TOO_LARGE, "request body exceeds the policy limit")

    return BrokerRequest(
        origin=request_payload["origin"],
        method=request_payload["method"],
        path=request_payload["path"],
        headers=tuple(headers),
        body=body,
    )


class MockBrokerServer:
    """Ephemeral loopback broker server used by the integration tests.

    ``clock`` is the *trusted* epoch clock and ``monotonic`` the inbound
    deadline clock; both are injected so timeout and expiry behaviour are
    deterministic.  The adapter's envelope carries no timestamp.
    """

    ENDPOINT = "/broker/request"

    def __init__(
        self,
        broker: Broker,
        *,
        clock: Callable[[], int],
        monotonic: Callable[[], float] | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        if not isinstance(broker, Broker):
            raise TypeError("broker must be a Broker")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if monotonic is not None and not callable(monotonic):
            raise TypeError("monotonic must be callable")
        if host != "127.0.0.1":
            raise ValueError("the mock broker server only binds the loopback address")
        self._broker = broker
        self._clock = clock
        self._monotonic = monotonic if monotonic is not None else time.monotonic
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
        server.monotonic = self._monotonic  # type: ignore[attr-defined]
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
    "InboundProtocolError",
    "InboundTimeout",
    "MAX_ENVELOPE_BYTES",
    "MAX_ENVELOPE_FIELD_CHARS",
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
    "read_bounded_body",
]
