"""Short-lived broker capabilities bound to role, task, session and revision (A04).

Threat boundary
---------------
A capability is the *only* thing an adapter can present to the broker.  It is
issued by the protected supervisor (never by the adapter, the candidate or the
model), it is short lived and it is bound to one role, one task, one session and
one authorization revision.  The registry in this module is the broker-side
source of truth: a capability object presented by a caller is only a claim.

Converging design points:

* the whole claim is type- and format-validated with **whole-string** matching
  (``fullmatch``; a regex ``$`` anchor would accept a trailing newline) before
  any registry lookup, so malformed or unhashable claims are stable
  ``CAPABILITY_INVALID`` refusals rather than Python exceptions;
* :meth:`CapabilityIssuer.check` returns a :class:`CapabilityRecord` carrying the
  **registry** capability plus its non-authorizing correlation id.  Audit code
  must take metadata from the record only - never from the caller's claim;
* :meth:`CapabilityRecord` values are also the only source of the audit
  correlation id; the bearer id is never copied into an event;
* :meth:`CapabilityIssuer.consume` samples the trusted clock **inside** the
  budget lock and re-checks expiry/revocation with that fresh value, so a wait
  for the lock cannot leave a stale timestamp;
* the TTL has a policy ceiling, every capability has an atomic request budget,
  the registry is bounded and issuance is idempotent-safe against id collisions.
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

_CAPABILITY_ID = re.compile(r"cap_[0-9a-f]{32}")
_CORRELATION_ID = re.compile(r"corr_[0-9a-f]{32}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    """Whole-string match (``fullmatch``: no trailing-newline acceptance)."""

    return isinstance(value, str) and pattern.fullmatch(value) is not None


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


@dataclass(frozen=True, slots=True)
class CapabilityRecord:
    """Registry-verified capability plus its non-authorizing correlation id."""

    capability: Capability
    correlation_id: str


def _claim_fault(capability: object) -> str | None:
    """Return a non-secret description of the first malformed claim field."""

    if not isinstance(capability, Capability):
        return "claim must be a Capability"
    if not _matches(_CAPABILITY_ID, capability.capability_id):
        return "capability_id is malformed"
    if not isinstance(capability.role, str) or capability.role not in ALLOWED_ROLES:
        return "role is invalid"
    if not _matches(_IDENTIFIER, capability.task_id):
        return "task_id is malformed"
    if not _matches(_IDENTIFIER, capability.session_id):
        return "session_id is malformed"
    if not _matches(_REVISION, capability.revision):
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
        if not _matches(_IDENTIFIER, task_id):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "task_id is not a valid identifier")
        if not _matches(_IDENTIFIER, session_id):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "session_id is not a valid identifier")
        if not _matches(_REVISION, revision):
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
            if not _matches(_CAPABILITY_ID, capability_id):
                raise Refused(BrokerReason.CAPABILITY_INVALID, "capability id is not well formed")
            if capability_id in self._issued:
                raise Refused(BrokerReason.CAPABILITY_INVALID, "capability id collision")
            correlation_id = self._correlation_factory()
            if not _matches(_CORRELATION_ID, correlation_id):
                raise Refused(BrokerReason.CAPABILITY_INVALID, "correlation id is not well formed")
            if any(entry.correlation_id == correlation_id for entry in self._issued.values()):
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

    def revoke_silently(self, capability_id: object) -> None:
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

    def record_for(self, capability_id: object) -> CapabilityRecord | None:
        """Return the registry record for an id, or ``None`` if it is unknown.

        This is the *only* metadata source audit code may use: it validates the
        id with whole-string matching and returns registry values, never fields
        taken from a caller-supplied claim.
        """

        if not _matches(_CAPABILITY_ID, capability_id):
            return None
        with self._lock:
            entry = self._issued.get(capability_id)  # type: ignore[arg-type]
            if entry is None:
                return None
            return CapabilityRecord(capability=entry.capability, correlation_id=entry.correlation_id)

    def correlation_for(self, capability: Capability) -> str:
        """Return the audit correlation id for a claim found in the registry.

        The claim's *metadata* is not trusted here; only its id is used as a
        registry key.  Broker audit paths use :meth:`record_for` directly.
        """

        fault = _claim_fault(capability)
        if fault is not None:
            raise Refused(BrokerReason.CAPABILITY_INVALID, fault)
        with self._lock:
            entry = self._issued.get(capability.capability_id)
            if entry is None:
                raise Refused(BrokerReason.CAPABILITY_UNKNOWN, "capability is not known")
            return entry.correlation_id

    def check(self, capability: Capability, now: int) -> CapabilityRecord:
        """Validate a presented claim and return the registry record."""

        fault = _claim_fault(capability)
        if fault is not None:
            raise Refused(BrokerReason.CAPABILITY_INVALID, fault)
        if not _is_int(now):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "now must be an int epoch second")
        with self._lock:
            return self._check_locked(capability, now)

    def _check_locked(self, capability: Capability, now: int) -> CapabilityRecord:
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
        return CapabilityRecord(capability=registered, correlation_id=entry.correlation_id)

    # -- budget -----------------------------------------------------------

    def consume(
        self,
        record: CapabilityRecord | Capability,
        now: int,
        clock: Callable[[], int] | None = None,
    ) -> int:
        """Atomically re-check and spend one request; return the remaining budget.

        The trusted clock is sampled **inside** the budget lock (via ``clock``,
        defaulting to the issuer clock) and combined with the caller's ``now`` by
        taking the later value, so a capability that expired while the request
        waited for the lock cannot reach egress.
        """

        if isinstance(record, CapabilityRecord):
            capability = record.capability
        elif isinstance(record, Capability):
            capability = record
        else:
            raise Refused(BrokerReason.CAPABILITY_INVALID, "claim must be a Capability")
        fault = _claim_fault(capability)
        if fault is not None:
            raise Refused(BrokerReason.CAPABILITY_INVALID, fault)
        if not _is_int(now):
            raise Refused(BrokerReason.CAPABILITY_INVALID, "now must be an int epoch second")
        with self._lock:
            source = clock if clock is not None else self._clock
            try:
                fresh = source()
            except Exception as exc:  # pragma: no cover - clock implementation bug
                raise Refused(
                    BrokerReason.POLICY_INVALID, "trusted clock raised an exception"
                ) from exc
            if not _is_int(fresh):
                raise Refused(
                    BrokerReason.POLICY_INVALID, "trusted clock returned a non-int value"
                )
            effective_now = max(now, fresh)
            verified = self._check_locked(capability, effective_now)
            stored = verified.capability
            entry = self._issued[stored.capability_id]
            if entry.used >= stored.request_budget:
                raise Refused(
                    BrokerReason.CAPABILITY_BUDGET_EXHAUSTED,
                    "capability request budget is exhausted",
                )
            entry.used += 1
            return stored.request_budget - entry.used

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
    "CapabilityRecord",
    "MAX_CAPABILITIES",
]
