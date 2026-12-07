"""OpenCode Go headless adapter client (mock-first, fail-closed).

Threat boundary
---------------
The client holds **no provider credential**.  It receives a short-lived
supervisor :class:`Capability`, but that token is used only for local expiry
checks, as a forbidden-echo marker and for sanitized audit context; it is
never serialized into the request body, headers, return values or ``repr``.

One ``run_task`` call performs, in order:

1. ``pin.require_verified()`` - any ``UNVERIFIED`` pin blocks live execution;
2. capability expiry check against the injected clock;
3. payload shape + model allowlist checks;
4. **control-plane projection** of the caller task through
   :func:`agent_loop.providers.opencode_go.contract.project_task` (detached
   JSON-only tree, credential-shaped field names and capability-token echoes
   rejected, depth/node/byte budgets enforced *before* serialization);
5. canonical compact ASCII JSON serialization and an exact size check;
6. one or more transport attempts under an explicit transient budget and a
   pin-derived overall deadline - only ``TRANSIENT_UPSTREAM`` is retried, and
   never past the deadline; ``429``, timeouts and unknowns are never retried;
7. response aggregate-size, exact ``application/json`` content-type and strict
   result parsing, model/session verification and capability-token echo
   rejection; all ``repr`` output is metadata-only.

All dependencies (transport, session factory, clock, quota policy) are
injected so tests are deterministic and no global state is used.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Final

from ._json import JsonRejected, strict_load_object
from .config import ProviderPin
from .contract import project_task
from .errors import (
    AuthBlocked,
    ConfigInvalid,
    DeadlineExceeded,
    PossiblyBilledTimeout,
    ProtocolViolation,
    ProviderError,
    QuotaExhausted,
    RateLimited,
    RequestTooLarge,
    ResponseTooLarge,
    TransientUpstream,
    TransportTimeout,
    UnknownUsage,
)
from .result import RESULT_KEYS_WITHOUT_USAGE, TaskResult
from .session import (
    DEFAULT_USER_AGENT,
    SESSION_HEADER,
    SessionFactory,
    SessionId,
    build_headers,
    default_session_factory,
)
from .transport import (
    MAX_RESPONSE_HEADERS,
    BrokerRequest,
    BrokerResponse,
    Transport,
    is_json_content_type,
    response_size,
)
from .usage import (
    REASON_POSSIBLY_BILLED_TIMEOUT,
    REASON_USAGE_MISSING,
    DecisionKind,
    QuotaDecision,
    QuotaPolicy,
    UsageSnapshot,
    classify,
)

#: Placeholder inference path.  The real Go inference base path is unverified
#: (see README BLOCKED); verification must update this constant.
INFERENCE_PATH: Final = "/inference"
REQUEST_METHOD: Final = "POST"
PAYLOAD_KEYS: Final = frozenset({"model", "task"})
DEFAULT_TRANSIENT_ATTEMPTS: Final = 2
MAX_TRANSIENT_ATTEMPTS: Final = 3

_TASK_ID_RE: Final = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ROLE_RE: Final = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
TOKEN_MIN_CHARS: Final = 16
TOKEN_MAX_CHARS: Final = 512


@dataclass(frozen=True, slots=True)
class Capability:
    """Short-lived supervisor authorization for one role/task pair.

    ``token`` is a secret capability and ``expires_at`` is control-plane
    metadata; both are omitted from ``repr``.  The only representation allowed
    in logs is the masked role plus the first eight task-id characters.
    """

    task_id: str
    role: str
    expires_at: datetime
    token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.task_id, str) or not _TASK_ID_RE.fullmatch(self.task_id):
            raise ConfigInvalid("capability.task_id")
        if not isinstance(self.role, str) or not _ROLE_RE.fullmatch(self.role):
            raise ConfigInvalid("capability.role")
        token = self.token
        if not isinstance(token, str) or not TOKEN_MIN_CHARS <= len(token) <= TOKEN_MAX_CHARS:
            raise ConfigInvalid("capability.token")
        if any(not 0x21 <= ord(char) <= 0x7E for char in token):
            raise ConfigInvalid("capability.token")
        expires_at = self.expires_at
        if not isinstance(expires_at, datetime):
            raise ConfigInvalid("capability.expires_at:type")
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise ConfigInvalid("capability.expires_at:naive")
        try:
            normalized_expiry = expires_at.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            raise ConfigInvalid("capability.expires_at:range") from None
        object.__setattr__(self, "expires_at", normalized_expiry)

    def __repr__(self) -> str:
        # Metadata only: no token, no expiry, no full task id.
        return f"Capability(role={self.role}, task_id={self.task_id[:8]})"


def mask_capability(capability: Capability) -> str:
    """Return the only capability representation allowed in logs/errors."""

    if not isinstance(capability, Capability):
        raise ConfigInvalid("capability.type")
    return f"role={capability.role} task={capability.task_id[:8]}"


def _system_clock() -> datetime:
    return datetime.now(timezone.utc)


def _decision_detail(decision: QuotaDecision) -> str:
    retry_at = decision.retry_at.isoformat() if decision.retry_at is not None else "none"
    return f"retry_at:{retry_at};manual:{int(decision.requires_manual_check)}"


class OpenCodeGoClient:
    """Headless adapter for the OpenCode Go inference surface."""

    def __init__(
        self,
        pin: ProviderPin,
        transport: Transport,
        session_factory: SessionFactory | None = None,
        clock: Callable[[], datetime] | None = None,
        *,
        policy: QuotaPolicy | None = None,
        max_transient_attempts: int = DEFAULT_TRANSIENT_ATTEMPTS,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if not isinstance(pin, ProviderPin):
            raise ConfigInvalid("client.pin_type")
        if not callable(getattr(transport, "send", None)):
            raise ConfigInvalid("client.transport_type")
        if session_factory is None:
            session_factory = default_session_factory()
        if not callable(session_factory):
            raise ConfigInvalid("client.session_factory_type")
        if clock is None:
            clock = _system_clock
        if not callable(clock):
            raise ConfigInvalid("client.clock_type")
        if policy is None:
            policy = QuotaPolicy()
        if not isinstance(policy, QuotaPolicy):
            raise ConfigInvalid("client.policy_type")
        if (
            isinstance(max_transient_attempts, bool)
            or not isinstance(max_transient_attempts, int)
            or not 1 <= max_transient_attempts <= MAX_TRANSIENT_ATTEMPTS
        ):
            raise ConfigInvalid("client.max_transient_attempts")
        if not isinstance(user_agent, str):
            raise ConfigInvalid("client.user_agent")

        self._pin = pin
        self._transport = transport
        self._session_factory = session_factory
        self._clock = clock
        self._policy = policy
        self._max_attempts = max_transient_attempts
        self._user_agent = user_agent

    def __repr__(self) -> str:
        return (
            "OpenCodeGoClient("
            f"pin={self._pin.status.value},"
            f"models={len(self._pin.model_allowlist)},"
            f"origins={len(self._pin.allowed_origins)},"
            f"max_transient_attempts={self._max_attempts}"
            ")"
        )

    def run_task(
        self,
        payload: Mapping[str, object],
        session: SessionId | str | None,
        capability: Capability,
    ) -> TaskResult:
        """Execute one bounded task request and return the validated result.

        Retry pacing is deliberately outside this adapter: a transient retry is
        attempted immediately within the explicit attempt budget and the
        pin-derived deadline, and the broker or supervisor owns scheduling.
        Nothing here sleeps.
        """

        self._pin.require_verified()
        self._check_capability(capability, self._now())

        model, task = self._validate_payload(payload)
        self._pin.require_model(model)

        if session is None:
            validated_session = self._mint_session()
        else:
            validated_session = SessionId.coerce(session)
        # Detach the validated value: the caller's SessionId object may be
        # mutated afterwards; every later use reads this immutable instance.
        session_id = SessionId(validated_session.value)

        body = self._build_body(model, task, capability)
        # Caller-selected session/user-agent/model values and the serialized
        # body (including numeric forms of a decimal-only token) must not carry
        # the known capability token; rejection happens before any transport.
        self._reject_outbound_token(
            capability.token, session_id.value, self._user_agent, model, body
        )
        headers = build_headers(session_id, self._user_agent)
        # The session travels as a validated field; its header is derived at
        # broker handoff and may not be caller-injected.
        headers.pop(SESSION_HEADER, None)
        request = BrokerRequest(
            origin=self._pin.primary_origin,
            method=REQUEST_METHOD,
            path=INFERENCE_PATH,
            headers=headers,
            body=body,
            session=session_id,
        )

        now = self._now()
        try:
            deadline = now + timedelta(seconds=self._pin.max_total_s)
        except (OverflowError, ValueError):
            raise DeadlineExceeded("client.deadline") from None
        attempt = 1
        while True:
            # One current timestamp for both pre-dispatch checks; the inclusive
            # expiry boundary refuses an attempt at exactly the deadline.
            now = self._now()
            if now >= deadline:
                raise DeadlineExceeded("client.deadline")
            self._check_capability(capability, now)
            response = self._send(request, deadline)
            if self._now() >= deadline:
                raise DeadlineExceeded("response.deadline")
            if len(response.headers) > MAX_RESPONSE_HEADERS:
                raise ProtocolViolation("response.headers:count")
            if response_size(response) > self._pin.max_response_bytes:
                raise ResponseTooLarge("response.size")
            if response.status == 200:
                return self._finish_success(response, session_id, capability)
            usage = self._try_parse_usage(response)
            decision = classify(
                response.status,
                response.headers,
                usage,
                self._now(),
                self._policy,
            )
            if decision.kind is DecisionKind.TRANSIENT and attempt < self._max_attempts:
                attempt += 1
                continue
            self._raise_for_decision(decision, response.status, capability.token)

    # -- internals ---------------------------------------------------------

    def _now(self) -> datetime:
        try:
            now = self._clock()  # type: ignore[operator]
        except Exception:
            raise ConfigInvalid("clock.invalid") from None
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ConfigInvalid("clock.invalid")
        try:
            return now.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            # An aware datetime near a representable boundary can overflow when
            # converted to UTC; fail closed with a stable config detail.
            raise ConfigInvalid("clock.invalid") from None

    def _check_capability(self, capability: object, now: datetime) -> None:
        if not isinstance(capability, Capability):
            raise ConfigInvalid("capability.type")
        if capability.expires_at <= now:
            raise AuthBlocked("capability.expired")

    def _mint_session(self) -> SessionId:
        try:
            minted = self._session_factory()  # type: ignore[operator]
        except ProviderError:
            raise
        except Exception:
            raise ConfigInvalid("session.factory_error") from None
        return SessionId.coerce(minted)

    @staticmethod
    def _validate_payload(payload: object) -> tuple[str, object]:
        if not isinstance(payload, Mapping):
            raise ProtocolViolation("payload.type")
        if set(payload.keys()) != PAYLOAD_KEYS:
            raise ProtocolViolation("payload.fields")
        model = payload["model"]
        if not isinstance(model, str):
            raise ProtocolViolation("payload.model")
        return model, payload["task"]

    @staticmethod
    def _reject_outbound_token(
        token: str, session_value: str, user_agent: str, model: str, body: bytes
    ) -> None:
        """Reject the known capability token in every outbound field.

        This covers the caller-selected session and user-agent, the allowlisted
        model value and the *serialized* body (so a decimal-only token that was
        supplied as a JSON integer is still caught).
        """

        if token in session_value:
            raise ProtocolViolation("session.capability_reflection")
        if token in user_agent:
            raise ProtocolViolation("user_agent.capability_reflection")
        if token in model:
            raise ProtocolViolation("model.capability_reflection")
        try:
            body_text = body.decode("ascii")
        except UnicodeDecodeError:
            raise ProtocolViolation("payload.capability_reflection") from None
        if token in body_text:
            raise ProtocolViolation("payload.capability_reflection")

    def _build_body(self, model: str, task: object, capability: Capability) -> bytes:
        # Size the envelope exactly (compact, ASCII-only) before the task
        # fragment is projected, so the task budget excludes it and an
        # oversized body is never serialized first.
        try:
            model_json = json.dumps(
                model, ensure_ascii=True, separators=(",", ":"), allow_nan=False
            )
        except (TypeError, ValueError):
            raise ProtocolViolation("payload.serialize") from None
        envelope_bytes = len('{"model":') + len(model_json) + len(',"task":') + len("}")
        task_budget = self._pin.max_request_bytes - envelope_bytes
        if task_budget <= 0:
            raise RequestTooLarge("payload.size")

        projected = project_task(
            task, capability_token=capability.token, max_bytes=task_budget
        )
        try:
            task_json = json.dumps(
                projected, ensure_ascii=True, separators=(",", ":"), allow_nan=False
            )
        except RecursionError:
            raise ProtocolViolation("payload.depth") from None
        except (TypeError, ValueError):
            raise ProtocolViolation("payload.serialize") from None
        body = (
            '{"model":' + model_json + ',"task":' + task_json + "}"
        ).encode("ascii")
        if len(body) > self._pin.max_request_bytes:
            raise RequestTooLarge("payload.size")
        return body

    def _send(self, request: BrokerRequest, deadline: datetime) -> BrokerResponse:
        try:
            response = self._transport.send(request, deadline=deadline)
        except TransportTimeout:
            raise PossiblyBilledTimeout("transport.timeout") from None
        except TimeoutError:
            raise PossiblyBilledTimeout("transport.timeout") from None
        except ProviderError:
            raise
        except Exception:
            raise ProtocolViolation("transport.error") from None
        if not isinstance(response, BrokerResponse):
            raise ProtocolViolation("transport.response_type")
        return response

    def _finish_success(
        self, response: BrokerResponse, session_id: SessionId, capability: Capability
    ) -> TaskResult:
        content_type = response.header("content-type")
        if not is_json_content_type(content_type):
            raise ProtocolViolation("response.content_type")
        try:
            result = TaskResult.parse(
                response.body, session_id, max_bytes=self._pin.max_response_bytes
            )
        except ProtocolViolation:
            # Strict TaskResult validation stays in force.  Only an *otherwise
            # valid* success response that merely lacks usage is an unknown
            # quota outcome; the non-usage fields are revalidated through the
            # same TaskResult field rules and the model allowlist first, so an
            # invalid status/summary/files/model can never be relabeled.
            self._raise_for_missing_usage(response.body, session_id)
            raise
        decision = classify(
            200,
            response.headers,
            result.usage,
            self._now(),
            self._policy,
        )
        if decision.kind is not DecisionKind.OK:
            raise ProtocolViolation(f"outcome:{decision.reason}")
        self._pin.require_model(result.model)
        self._reject_capability_reflection(result, capability.token)
        return result

    def _raise_for_missing_usage(self, payload: bytes, session_id: SessionId) -> None:
        """Raise ``UnknownUsage`` only for an otherwise-valid usage omission.

        Returns silently when the payload is not a result object with exactly
        the five non-usage fields, so the caller re-raises the original
        protocol violation.
        """

        try:
            data = strict_load_object(payload, max_bytes=self._pin.max_response_bytes)
        except JsonRejected:
            return
        if not isinstance(data, dict) or set(data.keys()) != RESULT_KEYS_WITHOUT_USAGE:
            # Not the usage-omission shape: keep the original protocol error.
            return
        model = TaskResult.validate_fields_without_usage(
            data, expected_session=session_id
        )
        self._pin.require_model(model)
        raise UnknownUsage("usage.missing")

    @staticmethod
    def _reject_capability_reflection(result: TaskResult, token: str) -> None:
        haystacks = [result.summary, result.model, result.session_id, *result.files_changed]
        for window in result.usage.windows:
            # A decimal-only token can be reflected inside a usage counter, and
            # a timestamp-shaped token can be reflected through reset_at.
            haystacks.extend(
                (
                    str(window.remaining),
                    str(window.limit),
                    window.reset_at.isoformat(),
                    window.reset_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                )
            )
        for value in haystacks:
            if token in value:
                raise ProtocolViolation("result.capability_reflection")

    def _try_parse_usage(self, response: BrokerResponse) -> UsageSnapshot | None:
        if not response.body:
            return None
        if not is_json_content_type(response.header("content-type")):
            return None
        try:
            return UsageSnapshot.parse(
                response.body, max_bytes=self._pin.max_response_bytes
            )
        except ProviderError:
            return None

    def _raise_for_decision(
        self, decision: QuotaDecision, status: int, token: str
    ) -> None:
        # Provider-controlled retry metadata may echo the capability token (for
        # example a timestamp-shaped token reflected via a usage reset); it must
        # not be copied into a loggable error detail or returned decision text.
        if decision.retry_at is not None:
            retry_at = decision.retry_at
            for rendered in (
                retry_at.isoformat(),
                retry_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ):
                if token in rendered:
                    raise ProtocolViolation("retry_at.capability_reflection")
        if decision.kind is DecisionKind.AUTH_BLOCKED:
            raise AuthBlocked(f"status:{status}")
        if decision.kind is DecisionKind.QUOTA_EXHAUSTED:
            raise QuotaExhausted(_decision_detail(decision))
        if decision.kind is DecisionKind.RATE_LIMITED:
            raise RateLimited(_decision_detail(decision))
        if decision.kind is DecisionKind.TRANSIENT:
            raise TransientUpstream(f"attempts:{self._max_attempts}")
        if decision.kind is DecisionKind.UNKNOWN:
            if decision.reason == REASON_POSSIBLY_BILLED_TIMEOUT:
                raise PossiblyBilledTimeout("timeout")
            if decision.reason == REASON_USAGE_MISSING:
                raise UnknownUsage("usage.missing")
            raise ProtocolViolation(f"status:{status}")
        raise ProtocolViolation(f"outcome:{decision.reason}")


__all__ = [
    "INFERENCE_PATH",
    "REQUEST_METHOD",
    "PAYLOAD_KEYS",
    "DEFAULT_TRANSIENT_ATTEMPTS",
    "MAX_TRANSIENT_ATTEMPTS",
    "TOKEN_MIN_CHARS",
    "TOKEN_MAX_CHARS",
    "Capability",
    "mask_capability",
    "OpenCodeGoClient",
]
