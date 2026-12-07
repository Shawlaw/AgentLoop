"""Short-lived broker capabilities bound to role, task, session and revision (A04).

Threat boundary
---------------
A capability is the *only* thing an adapter can present to the broker.  It is
issued by the protected supervisor (never by the adapter, the candidate or the
model), it is short lived and it is bound to one role, one task, one session and
one authorization revision.  The registry in this module is the broker-side
source of truth: a capability object presented by a caller is only a claim and
:meth:`CapabilityIssuer.check` validates its shape first, then compares it
against the registry field by field.

Fail-closed behaviours:

* the whole claim is type- and format-validated *before* any registry lookup, so
  a malformed or unhashable claim is a stable ``CAPABILITY_INVALID`` refusal, not
  a Python exception, and a ``True``/``1`` type confusion cannot compare equal
  to a registered integer;
* unknown, revoked, expired, future-issued, tampered or malformed capabilities
  are refused with a stable ``CAPABILITY_*`` code;
* the TTL has a policy ceiling; a caller cannot ask for a longer-lived token;
* every capability has a request budget that is consumed atomically, and
  :meth:`consume` re-checks expiry and revocation with the time it is given, so
  the broker can pass a *fresh* trusted timestamp at spending time;
* the registry is bounded, so unbounded issuance is refused;
* every capability gets a separate non-authorizing correlation id used by the
  broker for audit records; the bearer id itself is never persisted in events.

Time comes from an injected clock so expiry and budget tests are deterministic;
there is no ambient wall-clock dependency.
"""

from __future__ import annotations

import re
import secrets
import threading
from dataclasses import dataclass
from typing import Callable

from .errors import BrokerReason, Refused
from .policy import BrokerPolicy

#: Roles a capability may be bound to.  Anything else is a program error.
ALLOWED_ROLES: frozenset[str] = frozenset({"worker", "reviewer"})

MAX_CAPABILITIES = 512

_CAPABILITY_ID = re.compile(r"^cap_[0-9a-f]{32}$")
_CORRELATION_ID = re.compile(r"^corr_[0-9a-f]{32}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_REVISION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _default_id_factory() -> str:
    return "cap_" + secrets.token_hex(16)


def _default_correlation_factory() -> str:
    return "corr_" + secrets.token_hex(16)


@dataclass(frozen=True, slots=True)
class Capability:
    """A short-lived, budgeted capability claim presented to the broker."""

    capability_id: str
    role: str
    task_id: str
    session_id: str
    revision: str
    issued_at: int
    expires_at: int
    request_budget: int


def _claim_fault(capability: object) -> str | None:
    """Return a non-secret description of the first malformed claim field."""

    if not isinstance(capability, Capability):
        return "claim must be a Capability"
    if not isinstance(capability.capability_id, str) or not _CAPABILITY_ID.match(
        capability.capability_id
    ):
        return "capability_id is malformed"
    if (
        not isinstance(capability.role, str)
        or capability.role not in ALLOWED_ROLES
    ):
        return "role is invalid"
    for label, value in (("task_id", capability.task_id), ("session_id", capability.session_id)):
        if not isinstance(value, str) or not _IDENTIFIER.match(value):
            return f"{label} is malformed"
    if not isinstance(capability.revision, str) or not _REVISION.match(capability.revision):
        return "revision is malformed"
    for label, value in (
        ("issued_at", capability.issued_at),
        ("expires_at", capability.expires_at),
        ("request_budget", capability.request_budget),
    ):
        if not _is_int(value):
            return f"{label} is not an int"
    if capability.expires_at <= capability.issued_at:
        return "expires_at must be after issued_at"
    if capability.request_budget < 1:
        return "request_budget must be positive"
    return None


class _Issued:
    """Broker-side registry record (mutable state kept private and locked)."""

    __slots__ = ("capability", "correlation_id", "revoked", "used")

    def __init__(self, capability: Capability, correlation_id: str) -> None:
        self.capability = capability
        self.correlation_id = correlation_id
        self.revoked = False
        self.used = 0


class CapabilityIssuer:
    """Issues, checks, budgets and revokes capabilities for one broker."""

    def __init__(
        self,
        policy: BrokerPolicy,
        clock: Callable[[], int],
        *,
        id_factory: Callable[[], str] | None = None,
        correlation_factory: Callable[[], str] | None = None,
        max_capabilities: int = MAX_CAPABILITIES,
    ) -> None:
        if not isinstance(policy, BrokerPolicy):
            raise TypeError("policy must be a BrokerPolicy")
        policy.validate()
        if not callable(clock):
            raise TypeError("clock must be callable")
        if id_factory is not None and not callable(id_factory):
            raise TypeError("id_factory must be callable")
        if correlation_factory is not None and not callable(correlation_factory):
            raise TypeError("correlation_factory must be callable")
        if not _is_int(max_capabilities) or max_capabilities <= 0:
            raise ValueError("max_capabilities must be a positive int")
        self._policy = policy
        self._clock = clock
        self._id_factory = id_factory or _default_id_factory
        self._correlation_factory = correlation_factory or _default_correlation_factory
        self._max_capabilities = max_capabilities
        self._issued: dict[str, _Issued] = {}
        self._lock = threading.RLock()

    @property
    def policy(self) -> BrokerPolicy:
        """The policy this issuer was constructed under (trusted configuration)."""

        return self._policy

    # -- issuance ---------------------------------------------------------

    def issue(
        self,
        role: str,
        task_id: str,
        session_id: str,
        revision: str,
        ttl_s: int,
    ) -> Capability:
        """Mint one capability, or refuse with a stable reason."""

        if role not in ALLOWED_ROLES:
            raise Refused(BrokerReason.CAPABILITY_INVALID, f"role {role!r} is not allowed")
        for label, value in (("task_id", task_id), ("session_id", session_id)):
            if not isinstance(value, str) or not _IDENTIFIER.match(value):
                raise Refused(BrokerReason.CAPABILITY_INVALID, f"{label} is not a valid identifier")
        if not isinstance(revision, str) or not _REVISION.match(revision):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "revision is not a valid identifier")
        if not _is_int(ttl_s):
            raise Refused(BrokerReason.CAPABILITY_TTL_INVALID, "ttl_s must be an int")
        if not 1 <= ttl_s <= self._policy.max_capability_ttl_s:
            raise Refused(
                BrokerReason.CAPABILITY_TTL_INVALID,
                f"ttl_s must be within 1..{self._policy.max_capability_ttl_s}",
            )

        now = self._now()
        with self._lock:
            if len(self._issued) >= self._max_capabilities:
                raise Refused(
                    BrokerReason.CAPABILITY_LIMIT_EXCEEDED,
                    "capability registry is full; revoke unused capabilities first",
                )
            capability_id = self._id_factory()
            if not isinstance(capability_id, str) or not _CAPABILITY_ID.match(capability_id):
                raise Refused(BrokerReason.CAPABILITY_INVALID, "capability id is not well formed")
            if capability_id in self._issued:
                raise Refused(BrokerReason.CAPABILITY_INVALID, "capability id collision")
            correlation_id = self._correlation_factory()
            if not isinstance(correlation_id, str) or not _CORRELATION_ID.match(correlation_id):
                raise Refused(BrokerReason.CAPABILITY_INVALID, "correlation id is not well formed")
            if any(
                entry.correlation_id == correlation_id for entry in self._issued.values()
            ):  # pragma: no cover - collision guard
                raise Refused(BrokerReason.CAPABILITY_INVALID, "correlation id collision")
            capability = Capability(
                capability_id=capability_id,
                role=role,
                task_id=task_id,
                session_id=session_id,
                revision=revision,
                issued_at=now,
                expires_at=now + ttl_s,
                request_budget=self._policy.max_requests_per_capability,
            )
            self._issued[capability_id] = _Issued(capability, correlation_id)
            return capability

    # -- lifecycle --------------------------------------------------------

    def revoke(self, capability_id: str) -> None:
        """Revoke a capability; revoking twice is idempotent but unknown ids refuse."""

        with self._lock:
            entry = self._issued.get(capability_id) if isinstance(capability_id, str) else None
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            entry.revoked = True

    def revoke_silently(self, capability_id: str) -> None:
        """Revoke if present, ignore unknown ids (used after a policy violation)."""

        with self._lock:
            entry = self._issued.get(capability_id) if isinstance(capability_id, str) else None
            if entry is not None:
                entry.revoked = True

    def is_revoked(self, capability_id: str) -> bool:
        with self._lock:
            entry = self._issued.get(capability_id) if isinstance(capability_id, str) else None
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            return entry.revoked

    def correlation_for(self, capability: Capability) -> str:
        """Return the non-authorizing audit id for a present capability."""

        fault = _claim_fault(capability)
        if fault is not None:
            raise Refused(BrokerReason.CAPABILITY_INVALID, fault)
        with self._lock:
            entry = self._issued.get(capability.capability_id)
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            return entry.correlation_id

    def check(self, capability: Capability, now: int) -> Capability:
        """Validate a presented claim and return the registry copy."""

        fault = _claim_fault(capability)
        if fault is not None:
            raise Refused(BrokerReason.CAPABILITY_INVALID, fault)
        if not _is_int(now):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "now must be an int epoch second")
        with self._lock:
            entry = self._issued.get(capability.capability_id)
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            if entry.revoked:
                raise Refused(BrokerReason.CAPABILITY_REVOKED, "capability has been revoked")
            registered = entry.capability
            if now >= registered.expires_at:
                raise Refused(BrokerReason.CAPABILITY_EXPIRED, "capability has expired")
            if now < registered.issued_at:
                raise Refused(BrokerReason.CAPABILITY_INVALID, "capability was issued in the future")
            for field_name in (
                "role",
                "task_id",
                "session_id",
                "revision",
                "issued_at",
                "expires_at",
                "request_budget",
            ):
                if getattr(registered, field_name) != getattr(capability, field_name):
                    raise Refused(
                        BrokerReason.CAPABILITY_MISMATCH,
                        f"capability claim differs from the registry in {field_name}",
                    )
            return registered

    # -- budget -----------------------------------------------------------

    def consume(self, capability: Capability, now: int) -> int:
        """Atomically re-check and spend one request; return the remaining budget.

        The re-check uses the supplied (fresh, trusted) ``now`` so a capability
        that expired while the request was being validated cannot reach egress.
        """

        with self._lock:
            registered = self.check(capability, now)
            entry = self._issued[registered.capability_id]
            if entry.used >= registered.request_budget:
                raise Refused(
                    BrokerReason.CAPABILITY_BUDGET_EXHAUSTED,
                    "capability request budget is exhausted",
                )
            entry.used += 1
            return registered.request_budget - entry.used

    def remaining_requests(self, capability_id: str) -> int:
        with self._lock:
            entry = self._issued.get(capability_id) if isinstance(capability_id, str) else None
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            return entry.capability.request_budget - entry.used

    # -- internals --------------------------------------------------------

    def _now(self) -> int:
        value = self._clock()
        if not _is_int(value):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "clock returned a non-int value")
        return value


__all__ = [
    "ALLOWED_ROLES",
    "Capability",
    "CapabilityIssuer",
    "MAX_CAPABILITIES",
]
