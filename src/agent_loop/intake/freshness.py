"""Active-authorization freshness: 30 s revalidation, 60 s hard expiry (A02, R4).

Threat boundary
---------------
A webhook can be lost or delayed, and a maintainer can edit the body or revoke
at any moment.  Authorization validity is therefore *not* refreshed by events,
heartbeats, tokens or restarts.  It is established only by a **round** that the
tracker itself performs:

* the tracker starts the round on its injected clock;
* the round performs the authoritative double read (passed the version the
  active window is bound to, so an observed change fails immediately);
* the round fetches the **current** Issue author/state metadata from the same
  Issue node inside that round (a snapshot from outside the round is ignored);
* the round asks the protected :func:`agent_loop.intake.authorization.authorize`
  gate (which reads the ledger head itself) whether this exact version is
  approved;
* the tracker then mints :class:`RoundVerification` itself and, only if the
  round finished inside the exclusive 60 s deadline, installs a window bound to
  the fingerprint, authorization revision and the current protected
  configuration fingerprint.

There is deliberately **no public completion API**: no caller can supply a
fingerprint, a read count, an ``AuthorizationDecision`` or a token.  The only
way to renew a window is :meth:`FreshnessTracker.run_round` (also exposed as the
module-level :func:`run_round` convenience).  A cached allow after revocation, a
hand-built decision and a replayed round therefore have no entry point.

Authority-bearing operations (:meth:`FreshnessTracker.issue_capability`,
:meth:`accept`, :meth:`should_accept_late_result`) always use the tracker's
*current* window and injected clock; there is no parameter through which a
caller can supply a window or a timestamp.  Stateless calculations live in
clearly named pure helpers (:func:`window_is_valid`,
:func:`window_remaining`, :func:`capability_deadline`,
:func:`result_is_timely`).

Rules: a round that starts at ``t`` may establish validity until ``t + 60 s``
(exclusive); the next revalidation is due at ``t + 30 s``; failures never
extend the window; observed fingerprint/authority/Issue-state changes invalidate
immediately; a restart has no window until a new round; capabilities never
outlive the remaining validity; diagnostics are fixed identifiers.
"""

from __future__ import annotations

import math
import re
import secrets
from dataclasses import dataclass
from threading import Lock
from typing import Any, Final, Protocol, Sequence, runtime_checkable

from .authorization import (
    AuthorizationDecision,
    AuthorizationLedger,
    VerifiedTask,
    authorize,
)
from .errors import IntakeError, IntakeReason
from .fingerprint import (
    HistoryExpectation,
    HistoryFingerprint,
    HistoryReader,
    VersionBinding,
    read_consensus,
)
from .identity import (
    IssueMetadataReader,
    ScannerProvenance,
    TrustedConfig,
    _snapshot_issue_metadata,
    trusted_config_fingerprint,
)

__all__ = [
    "AuthorizationWindow",
    "Capability",
    "DEFAULT_MAX_VALIDITY_S",
    "DEFAULT_REVALIDATE_AFTER_S",
    "FreshnessTracker",
    "MAX_REVALIDATE_AFTER_S",
    "MAX_VALIDITY_S",
    "MonotonicClock",
    "RoundOutcome",
    "RoundToken",
    "RoundVerification",
    "Watchdog",
    "capability_deadline",
    "remaining_from_receiver_start",
    "result_is_timely",
    "revalidate_due_at",
    "run_round",
    "window_is_valid",
    "window_remaining",
]

#: Hard ceiling: a successful round keeps the authoritative fingerprint valid
#: for at most this long.
MAX_VALIDITY_S: Final[float] = 60.0
#: Hard ceiling: an active task must start its next revalidation by then.
MAX_REVALIDATE_AFTER_S: Final[float] = 30.0

DEFAULT_MAX_VALIDITY_S: Final[float] = MAX_VALIDITY_S
DEFAULT_REVALIDATE_AFTER_S: Final[float] = MAX_REVALIDATE_AFTER_S

_ROLE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,31}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_ISSUE_NODE_RE = re.compile(r"^[!-~]{1,256}$")
_CAPABILITY_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_ISSUED_CAPABILITY_LIMIT: Final[int] = 256
_DETAIL_CANCELLED = "round_cancelled"

#: Fixed diagnostic identifiers.  Untrusted text (reader messages, ledger
#: details, issue-reader messages) is never copied into these values.
_DETAIL_TRANSIENT = "transient_read_failure"
_DETAIL_INVALIDATED = "invalidated_{reason}"
_DETAIL_CONSENSUS = "consensus_unproven"
_DETAIL_TIMELY = "round_not_timely"
_DETAIL_AUTHORIZATION = "authorization_mismatch"
_DETAIL_DRIFT = "fingerprint_changed"
_DETAIL_ROUND_BUSY = "round_in_progress"
_DETAIL_ISSUE_METADATA = "issue_metadata_mismatch"
_DETAIL_COMPLETION_CLOCK = "completion_clock_failed"


@runtime_checkable
class MonotonicClock(Protocol):
    """Injected monotonic clock (``time.monotonic`` in production)."""

    def now(self) -> float: ...


def _clock_now(clock: MonotonicClock) -> float:
    if not hasattr(clock, "now"):
        raise TypeError("clock must provide now()")
    value = clock.now()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("clock.now() must return a number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("clock.now() must be finite")
    return number


def _finite(value: object, reason: IntakeReason, detail: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IntakeError(reason, detail)
    number = float(value)
    if not math.isfinite(number):
        raise IntakeError(reason, detail)
    return number


def _is_valid_role(role: object) -> bool:
    return type(role) is str and _ROLE_RE.fullmatch(role) is not None


def _validate_role(role: object) -> None:
    if not _is_valid_role(role):
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "role")


def _invalidate_detail(reason: IntakeReason) -> str:
    return _DETAIL_INVALIDATED.format(reason=reason.value.lower())


@dataclass(frozen=True)
class RoundToken:
    """Identity of one revalidation round, bound to its issuing tracker.

    ``tracker_nonce`` makes a token from another tracker instance unusable even
    when round numbers and clocks happen to coincide.  Tokens are minted and
    consumed by :meth:`FreshnessTracker.run_round`; the type remains public only
    for the pure :func:`revalidate_due_at` calculation.
    """

    round_id: int
    started_at: float
    tracker_nonce: str
    generation: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.round_id, bool) or not isinstance(self.round_id, int) or self.round_id < 1:
            raise ValueError("round_id must be a positive integer")
        _finite(self.started_at, IntakeReason.FRESHNESS_UNVERIFIED, "token_started_at")
        if not isinstance(self.tracker_nonce, str) or not self.tracker_nonce:
            raise ValueError("tracker_nonce must be a non-empty string")
        if isinstance(self.generation, bool) or not isinstance(self.generation, int) or self.generation < 0:
            raise ValueError("generation must be a non-negative integer")


@dataclass(frozen=True)
class AuthorizationWindow:
    """Validity window created by one verified, tracker-internal round.

    ``authorization_revision`` binds the window to the approval revision that
    was revalidated; capabilities may not be issued for any other revision and
    an unbound window (``None``) can never issue one.  ``policy_fingerprint``
    binds it to the protected configuration (repository, policy revision,
    upstream allowlist, maintainer set, scanner identity) used by the round.
    A window longer than :data:`MAX_VALIDITY_S` is rejected at construction,
    including windows built outside the tracker.
    """

    round_id: int
    started_at: float
    valid_until: float
    fingerprint_sha256: str
    node_id: str
    repo_id: int
    issue_number: int
    body_sha256: str
    edit_ids: tuple[str, ...]
    authorization_revision: int | None
    policy_fingerprint: str

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not _ISSUE_NODE_RE.match(self.node_id):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_node_id")
        for name in ("repo_id", "issue_number"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, f"window_{name}")
        for name in ("fingerprint_sha256", "body_sha256", "policy_fingerprint"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _DIGEST_RE.match(value):
                raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, f"window_{name}")
        started = _finite(self.started_at, IntakeReason.FRESHNESS_UNVERIFIED, "window_started_at")
        valid_until = _finite(self.valid_until, IntakeReason.FRESHNESS_UNVERIFIED, "window_valid_until")
        if valid_until <= started:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_inverted")
        # Compare the represented deadline with the same ``start + ceiling``
        # expression the tracker uses to construct it.  Subtracting first can
        # round to just above the ceiling (e.g. 4.4 + 60.0 -> 60.00000000000001)
        # and wrongly reject a tracker-generated window.
        if valid_until > started + MAX_VALIDITY_S:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_ceiling")
        object.__setattr__(self, "started_at", started)
        object.__setattr__(self, "valid_until", valid_until)
        object.__setattr__(self, "edit_ids", tuple(self.edit_ids))
        if self.authorization_revision is not None and (
            isinstance(self.authorization_revision, bool)
            or not isinstance(self.authorization_revision, int)
            or self.authorization_revision < 1
        ):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_revision")


class RoundVerification:
    """Audit record of one completed round, minted by the tracker itself.

    It binds the tracker instance, the round token, the agreed fingerprint, the
    authorization revision and the protected configuration fingerprint.  No
    public API consumes it and direct construction/copying/pickling is rejected.
    """

    __slots__ = ("_fields",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("RoundVerification is minted by FreshnessTracker.run_round")

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("RoundVerification is immutable")

    def __delattr__(self, name: str) -> None:
        raise TypeError("RoundVerification is immutable")

    def __copy__(self) -> "RoundVerification":
        raise TypeError("RoundVerification cannot be copied")

    def __deepcopy__(self, memo: Any) -> "RoundVerification":
        raise TypeError("RoundVerification cannot be deep-copied")

    def __reduce__(self) -> Any:
        raise TypeError("RoundVerification cannot be pickled")

    def __getattr__(self, name: str) -> Any:
        fields = object.__getattribute__(self, "_fields")
        try:
            return fields[name]
        except KeyError:
            raise AttributeError(name) from None

    def __repr__(self) -> str:
        return "RoundVerification(<issued>)"

    @classmethod
    def _issue(cls, fields: dict[str, Any]) -> "RoundVerification":
        instance = object.__new__(cls)
        object.__setattr__(instance, "_fields", dict(fields))
        return instance


@dataclass(frozen=True)
class RoundOutcome:
    """Result of one revalidation round.

    ``window`` is the window in force *after* the call (the retained window on a
    transient failure).  ``extended`` says whether this round established
    validity; ``invalidated`` says the window was dropped because an observed
    change (history, authorization, Issue state) or an untrustworthy input was
    seen.  ``detail`` is a fixed identifier, never reader/ledger/API text.
    """

    round_id: int
    completed_at: float
    window: AuthorizationWindow | None
    extended: bool
    fingerprint_changed: bool
    invalidated: bool
    reason: IntakeReason | None
    detail: str
    evidence: RoundVerification | None = None

    def require_extended(self) -> AuthorizationWindow:
        if not self.extended or self.window is None:
            raise IntakeError(self.reason or IntakeReason.FRESHNESS_UNVERIFIED, self.detail)
        return self.window


@dataclass(frozen=True)
class Capability:
    """Short-lived capability bound to a revision, round and freshness deadline."""

    role: str
    authorization_revision: int
    round_id: int
    fingerprint_sha256: str
    issued_at: float
    expires_at: float
    capability_id: str = ""

    @property
    def ttl(self) -> float:
        return self.expires_at - self.issued_at


# ---------------------------------------------------------------------------
# stateless calculations (no authority)
# ---------------------------------------------------------------------------


def window_is_valid(window: AuthorizationWindow | None, now: float) -> bool:
    """Whether ``window`` would authorize work at monotonic time ``now``.

    Expiry is exclusive (``now < valid_until``).  A clock that moved backwards
    invalidates the window.  This is a pure calculation; capability decisions go
    through the tracker.
    """

    if not isinstance(window, AuthorizationWindow):
        return False
    check_time = _finite(now, IntakeReason.FRESHNESS_UNVERIFIED, "now")
    return window.started_at <= check_time < window.valid_until


def window_remaining(window: AuthorizationWindow | None, now: float) -> float:
    """Seconds of validity left, never negative (pure calculation)."""

    if not isinstance(window, AuthorizationWindow):
        return 0.0
    check_time = _finite(now, IntakeReason.FRESHNESS_UNVERIFIED, "now")
    if not window_is_valid(window, check_time):
        return 0.0
    return max(0.0, window.valid_until - check_time)


def capability_deadline(
    window: AuthorizationWindow | None,
    now: float,
    requested_ttl: float,
) -> float:
    """Return the absolute deadline a capability would get (pure calculation)."""

    if not isinstance(window, AuthorizationWindow):
        raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_missing")
    ttl = _finite(requested_ttl, IntakeReason.CAPABILITY_INVALID, "requested_ttl")
    if ttl <= 0.0:
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "requested_ttl")
    check_time = _finite(now, IntakeReason.FRESHNESS_EXPIRED, "now")
    if not window_is_valid(window, check_time):
        raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
    available = window_remaining(window, check_time)
    effective_ttl = min(ttl, available)
    if effective_ttl <= 0.0:
        raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
    return check_time + effective_ttl


def result_is_timely(
    window: AuthorizationWindow | None,
    result_revision: int,
    now: float,
) -> bool:
    """Whether a late result may still be accepted (pure calculation)."""

    if not isinstance(window, AuthorizationWindow) or window.authorization_revision is None:
        return False
    if isinstance(result_revision, bool) or not isinstance(result_revision, int):
        return False
    if result_revision != window.authorization_revision:
        return False
    return window_is_valid(window, now)


def revalidate_due_at(
    token: RoundToken,
    revalidate_after_s: float = DEFAULT_REVALIDATE_AFTER_S,
) -> float:
    """Monotonic time at which the next revalidation round must start."""

    if not isinstance(token, RoundToken):
        raise TypeError("token must be a RoundToken")
    delay = _finite(revalidate_after_s, IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_s")
    if delay < 0 or delay > MAX_REVALIDATE_AFTER_S:
        raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_ceiling")
    return token.started_at + delay


def remaining_from_receiver_start(
    sender_valid_until: float,
    receiver_request_started_at: float,
) -> float:
    """Conservative validity left, anchored to the *receiver's request start*.

    Both values must share the receiver's monotonic clock domain.  Anchoring to
    the request start (not to the response arrival) means a slow response can
    only shorten the effective window, never extend it.
    """

    valid_until = _finite(sender_valid_until, IntakeReason.FRESHNESS_UNVERIFIED, "sender_valid_until")
    started_at = _finite(
        receiver_request_started_at, IntakeReason.FRESHNESS_UNVERIFIED, "receiver_request_started_at"
    )
    return max(0.0, valid_until - started_at)


def _capability_shape(evidence: object) -> tuple[str, tuple[Any, ...]] | None:
    """Validate the complete capability shape and exact field types.

    A numerically equal ``bool``/``float`` must never substitute for an integer
    registry field, and an incomplete exact-type instance (missing slots) must
    be rejected rather than raising.  Returns the ID and registry binding, or
    ``None`` when the evidence is not a well-formed capability.
    """

    if type(evidence) is not Capability:  # noqa: E721 - exact type required
        return None
    try:
        role = evidence.role
        revision = evidence.authorization_revision
        round_id = evidence.round_id
        fingerprint = evidence.fingerprint_sha256
        issued_at = evidence.issued_at
        expires_at = evidence.expires_at
        capability_id = evidence.capability_id
    except (AttributeError, TypeError):
        return None
    if not _is_valid_role(role):
        return None
    if type(capability_id) is not str or not _CAPABILITY_ID_RE.fullmatch(capability_id):
        return None
    if type(revision) is not int or revision < 1:
        return None
    if type(round_id) is not int or round_id < 1:
        return None
    if type(fingerprint) is not str or not _DIGEST_RE.fullmatch(fingerprint):
        return None
    for moment in (issued_at, expires_at):
        # Tracker-minted capabilities always store binary64 floats; an int or
        # bool must not substitute for an equal numeric value.
        if type(moment) is not float:
            return None
        if not math.isfinite(moment):
            return None
    if float(expires_at) <= float(issued_at):
        return None
    return capability_id, (role, revision, round_id, fingerprint, issued_at, expires_at)


def _mint_capability(
    role: str,
    revision: int,
    window: AuthorizationWindow,
    now: float,
    requested_ttl: float,
) -> Capability:
    """Private capability minting; only the tracker's current window is used."""

    _validate_role(role)
    if type(revision) is not int or revision < 1:
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "revision")
    if window.authorization_revision is None:
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_unbound")
    if revision != window.authorization_revision:
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "revision_mismatch")
    deadline = capability_deadline(window, now, requested_ttl)
    check_time = _finite(now, IntakeReason.FRESHNESS_EXPIRED, "now")
    return Capability(
        role=role,
        authorization_revision=revision,
        round_id=window.round_id,
        fingerprint_sha256=window.fingerprint_sha256,
        issued_at=check_time,
        expires_at=deadline,
        capability_id=secrets.token_hex(16),
    )


def _capability_binding(capability: Capability) -> tuple[Any, ...]:
    """Fields that identify a capability issued by this tracker instance."""

    return (
        capability.role,
        capability.authorization_revision,
        capability.round_id,
        capability.fingerprint_sha256,
        capability.issued_at,
        capability.expires_at,
    )


# ---------------------------------------------------------------------------
# tracker
# ---------------------------------------------------------------------------


class FreshnessTracker:
    """Per-task freshness state and the only path that can renew authority.

    The tracker is clock-injected and holds only derived state: deleting the
    object (process restart) loses the window, which is the required fail-closed
    behaviour.  :meth:`run_round` performs the double read, the same-round Issue
    metadata read and the protected authorization call; no caller can supply a
    fingerprint, a read count, a decision or a completion token.
    """

    def __init__(
        self,
        clock: MonotonicClock,
        *,
        revalidate_after_s: float = DEFAULT_REVALIDATE_AFTER_S,
        max_validity_s: float = DEFAULT_MAX_VALIDITY_S,
    ) -> None:
        if not hasattr(clock, "now"):
            raise TypeError("clock must provide now()")
        self._clock = clock
        self._revalidate_after_s = _finite(
            revalidate_after_s, IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_s"
        )
        self._max_validity_s = _finite(
            max_validity_s, IntakeReason.FRESHNESS_UNVERIFIED, "max_validity_s"
        )
        if self._revalidate_after_s < 0.0 or self._revalidate_after_s > MAX_REVALIDATE_AFTER_S:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_ceiling")
        if self._max_validity_s <= 0.0 or self._max_validity_s > MAX_VALIDITY_S:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "validity_ceiling")
        if self._revalidate_after_s > self._max_validity_s:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_max")
        self._nonce = secrets.token_hex(16)
        self._state_lock = Lock()
        self._next_round_id = 0
        self._generation = 0
        self._pending: RoundToken | None = None
        self._window: AuthorizationWindow | None = None
        self._issued: dict[str, tuple[Any, ...]] = {}

    # -- state ---------------------------------------------------------
    def now(self) -> float:
        """Current monotonic time from the injected clock."""

        return _clock_now(self._clock)

    def current_window(self) -> AuthorizationWindow | None:
        with self._state_lock:
            return self._window

    def restart(self) -> None:
        """Simulate a process restart: all clock-derived state is dropped."""

        with self._state_lock:
            self._window = None
            self._pending = None
            self._issued.clear()
            self._generation += 1
            self._next_round_id += 1

    # -- pure helpers mirrored on the tracker --------------------------
    def revalidate_due_at(self, token: RoundToken) -> float:
        return revalidate_due_at(token, self._revalidate_after_s)

    def revalidation_due(self) -> bool:
        """Whether a revalidation round must start now (no window counts as due)."""

        if self.current_window() is None:
            return True
        check_time = self.now()
        window = self.current_window()
        return window is None or check_time >= window.started_at + self._revalidate_after_s

    # -- authority-bearing operations (tracker window + injected clock) --
    def issue_capability(self, role: str, revision: int, requested_ttl: float) -> Capability:
        check_time = self.now()
        window = self.current_window()
        if window is None:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_absent")
        capability = _mint_capability(role, revision, window, check_time, requested_ttl)
        with self._state_lock:
            if window is not self._window:
                raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_changed")
            self._issued[capability.capability_id] = _capability_binding(capability)
            while len(self._issued) > _ISSUED_CAPABILITY_LIMIT:
                self._issued.pop(next(iter(self._issued)))
        return capability

    def accept(self, role: str, revision: int) -> float:
        check_time = self.now()
        with self._state_lock:
            window = self._window
            if window is None:
                raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_absent")
            _validate_role(role)
            if type(revision) is not int or revision < 1:
                raise IntakeError(IntakeReason.CAPABILITY_INVALID, "revision")
            if window.authorization_revision is None:
                raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_unbound")
            if revision != window.authorization_revision:
                raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "revision_mismatch")
            if not window_is_valid(window, check_time):
                raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
            return window_remaining(window, check_time)

    def should_accept_late_result(self, evidence: object) -> bool:
        """Whether a late result may still be accepted.

        ``evidence`` must be a :class:`Capability` this tracker actually issued
        (the ID is registry-checked), from the **current** window's round, and
        still inside both its own capability deadline and the current window.
        A renewed window at the same revision therefore rejects results from an
        earlier window's capability, and an expired capability is rejected even
        while the window is still valid.
        """

        shape = _capability_shape(evidence)
        if shape is None:
            return False
        check_time = self.now()
        capability_id, binding = shape
        _, revision, round_id, fingerprint, issued_at, expires_at = binding
        with self._state_lock:
            window = self._window
            return (
                window is not None
                and self._issued.get(capability_id) == binding
                and round_id == window.round_id
                and fingerprint == window.fingerprint_sha256
                and revision == window.authorization_revision
                and issued_at <= check_time < expires_at
                and window_is_valid(window, check_time)
            )

    # -- round pipeline (the only renewal path) -------------------------
    def _begin_round(self) -> tuple[RoundToken, AuthorizationWindow | None]:
        started_at = _clock_now(self._clock)
        with self._state_lock:
            if self._pending is not None:
                raise IntakeError(IntakeReason.FRESHNESS_ROUND_INVALID, _DETAIL_ROUND_BUSY)
            self._next_round_id += 1
            token = RoundToken(
                round_id=self._next_round_id,
                started_at=started_at,
                tracker_nonce=self._nonce,
                generation=self._generation,
            )
            self._pending = token
            return token, self._window

    def _commit(self, token: RoundToken, window: AuthorizationWindow | None) -> bool:
        """Verify the reservation and publish under the restart/reservation lock."""

        with self._state_lock:
            if token is not self._pending or token.generation != self._generation:
                return False
            self._pending = None
            if window is not self._window:
                self._issued.clear()
            self._window = window
            return True

    def _cancelled(self, token: RoundToken, completed_at: float) -> RoundOutcome:
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=completed_at,
            window=self.current_window(),
            extended=False,
            fingerprint_changed=False,
            invalidated=False,
            reason=IntakeReason.FRESHNESS_ROUND_INVALID,
            detail=_DETAIL_CANCELLED,
        )

    def _completion_time(self) -> float | None:
        try:
            return _clock_now(self._clock)
        except Exception:
            return None

    def _finish_clock_failure(self, token: RoundToken) -> RoundOutcome:
        # Use the last known round timestamp for diagnostics. Only the owner of
        # the current reservation can clear the window and its capabilities.
        if not self._commit(token, None):
            return self._cancelled(token, token.started_at)
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=token.started_at,
            window=None,
            extended=False,
            fingerprint_changed=False,
            invalidated=True,
            reason=IntakeReason.FRESHNESS_UNVERIFIED,
            detail=_DETAIL_COMPLETION_CLOCK,
        )

    def _finish_transient(
        self,
        token: RoundToken,
        previous: AuthorizationWindow | None,
        trusted: TrustedConfig,
    ) -> RoundOutcome:
        if previous is not None:
            try:
                policy_fingerprint = trusted_config_fingerprint(trusted)
            except Exception:
                return self._finish_invalid(token, IntakeReason.CONFIG_INVALID)
            if previous.policy_fingerprint != policy_fingerprint:
                return self._finish_invalid(token, IntakeReason.AUTHORIZATION_STALE)
        completed_at = self._completion_time()
        if completed_at is None:
            return self._finish_clock_failure(token)
        if not self._commit(token, previous):
            return self._cancelled(token, completed_at)
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=completed_at,
            window=previous,
            extended=False,
            fingerprint_changed=False,
            invalidated=False,
            reason=IntakeReason.EDIT_HISTORY_UNAVAILABLE,
            detail=_DETAIL_TRANSIENT,
        )

    def _finish_invalid(
        self, token: RoundToken, reason: IntakeReason, detail: str | None = None
    ) -> RoundOutcome:
        completed_at = self._completion_time()
        if completed_at is None:
            return self._finish_clock_failure(token)
        if not self._commit(token, None):
            return self._cancelled(token, completed_at)
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=completed_at,
            window=None,
            extended=False,
            fingerprint_changed=True,
            invalidated=True,
            reason=reason,
            detail=detail if detail is not None else _invalidate_detail(reason),
        )

    def _finish_success(
        self,
        token: RoundToken,
        fingerprint: HistoryFingerprint,
        decision: AuthorizationDecision,
        trusted: TrustedConfig,
        previous: AuthorizationWindow | None,
    ) -> RoundOutcome:
        completed_at = self._completion_time()
        if completed_at is None:
            return self._finish_clock_failure(token)
        deadline = token.started_at + self._max_validity_s
        if not (token.started_at <= completed_at < deadline):
            # Measured on the injected clock, exclusive at the deadline.
            if not self._commit(token, None):
                return self._cancelled(token, completed_at)
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=False,
                invalidated=True,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail=_DETAIL_TIMELY,
            )
        record = decision.record
        if (
            not decision.ok
            or decision.reason is not None
            or decision.authorization_revision < 1
            or record.authorization_revision != decision.authorization_revision
            or record.body_sha256 != fingerprint.body_sha256
            or tuple(record.edit_ids) != tuple(fingerprint.edit_ids)
            or record.issue_number != fingerprint.issue_number
            or record.repo_id != fingerprint.repo_id
        ):
            if not self._commit(token, None):
                return self._cancelled(token, completed_at)
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=True,
                invalidated=True,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail=_DETAIL_AUTHORIZATION,
            )

        policy_fingerprint = trusted_config_fingerprint(trusted)
        if previous is not None and previous.fingerprint_sha256 != fingerprint.fingerprint_sha256:
            if not self._commit(token, None):
                return self._cancelled(token, completed_at)
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=True,
                invalidated=True,
                reason=IntakeReason.HISTORY_DRIFT,
                detail=_DETAIL_DRIFT,
            )

        try:
            window = AuthorizationWindow(
                round_id=token.round_id,
                started_at=token.started_at,
                valid_until=token.started_at + self._max_validity_s,
                fingerprint_sha256=fingerprint.fingerprint_sha256,
                node_id=fingerprint.node_id,
                repo_id=fingerprint.repo_id,
                issue_number=fingerprint.issue_number,
                body_sha256=fingerprint.body_sha256,
                edit_ids=tuple(fingerprint.edit_ids),
                authorization_revision=decision.authorization_revision,
                policy_fingerprint=policy_fingerprint,
            )
        except IntakeError:
            # Translate a construction failure before committing any state.
            if not self._commit(token, None):
                return self._cancelled(token, completed_at)
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=False,
                invalidated=True,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail="window_construction",
            )

        evidence = RoundVerification._issue(
            {
                "tracker_nonce": self._nonce,
                "round_id": token.round_id,
                "started_at": token.started_at,
                "completed_at": completed_at,
                "reader_reads": 2,
                "fingerprint_sha256": fingerprint.fingerprint_sha256,
                "body_sha256": fingerprint.body_sha256,
                "edit_ids": tuple(fingerprint.edit_ids),
                "authorization_revision": decision.authorization_revision,
                "policy_fingerprint": policy_fingerprint,
                "decision_ok": True,
            }
        )
        if not self._commit(token, window):
            return self._cancelled(token, completed_at)
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=completed_at,
            window=window,
            extended=True,
            fingerprint_changed=False,
            invalidated=False,
            reason=None,
            detail="",
            evidence=evidence,
        )

    def run_round(
        self,
        *,
        reader: HistoryReader,
        expected: HistoryExpectation,
        ledger: AuthorizationLedger,
        verified: VerifiedTask,
        trusted: TrustedConfig,
        issue_reader: IssueMetadataReader,
        paths: Sequence[str] = (),
        scanner_provenance: ScannerProvenance | None = None,
    ) -> RoundOutcome:
        """Execute one complete revalidation round against the protected sources.

        Everything that can renew a window happens inside this method: the
        double read (compared with the active window's bound version), the
        same-round Issue author/state read, the protected authorization gate and
        the tracker's own completion.  There is no way to inject a fingerprint,
        read count or decision.
        """

        if not isinstance(expected, HistoryExpectation):
            raise TypeError("expected must be a HistoryExpectation")
        if not isinstance(trusted, TrustedConfig):
            raise TypeError("trusted must be a TrustedConfig")
        token, previous = self._begin_round()
        active: VersionBinding | None = None
        if previous is not None:
            active = VersionBinding(
                previous.node_id,
                previous.repo_id,
                previous.issue_number,
                previous.body_sha256,
                previous.edit_ids,
            )

        try:
            fingerprint = read_consensus(reader, expected, active=active)
        except IntakeError as exc:
            if exc.reason is IntakeReason.EDIT_HISTORY_UNAVAILABLE:
                return self._finish_transient(token, previous, trusted)
            return self._finish_invalid(token, exc.reason)
        except Exception:
            return self._finish_invalid(token, IntakeReason.EDIT_HISTORY_INCONSISTENT)

        try:
            read_issue = getattr(issue_reader, "read_issue")
            if not callable(read_issue):
                raise TypeError("issue_reader.read_issue is not callable")
            issue_meta = _snapshot_issue_metadata(
                read_issue(expected.repo_full_name, expected.issue_number)
            )
        except Exception:
            # Covers method lookup failures, backend failures and incomplete or
            # malformed metadata: extraction and validation happen inside the
            # reader boundary and the active window is invalidated.
            return self._finish_invalid(
                token, IntakeReason.ISSUE_METADATA_INVALID, _DETAIL_ISSUE_METADATA
            )
        if (
            issue_meta.node_id != fingerprint.node_id
            or issue_meta.issue_number != fingerprint.issue_number
            or issue_meta.repo_id != fingerprint.repo_id
            or issue_meta.repo_full_name != expected.repo_full_name
        ):
            return self._finish_invalid(
                token, IntakeReason.ISSUE_METADATA_INVALID, _DETAIL_ISSUE_METADATA
            )

        try:
            decision = authorize(
                ledger,
                verified=verified,
                fingerprint=fingerprint,
                issue_meta=issue_meta,
                trusted=trusted,
                now=self.now(),
                scanner_provenance=scanner_provenance,
                paths=paths,
            )
        except IntakeError as exc:
            return self._finish_invalid(token, exc.reason)
        except Exception:
            return self._finish_invalid(token, IntakeReason.AUTHORIZATION_MISSING)
        if not decision.ok:
            return self._finish_invalid(
                token, decision.reason or IntakeReason.AUTHORIZATION_STALE
            )
        return self._finish_success(token, fingerprint, decision, trusted, previous)


def run_round(
    tracker: FreshnessTracker,
    *,
    reader: HistoryReader,
    expected: HistoryExpectation,
    ledger: AuthorizationLedger,
    verified: VerifiedTask,
    trusted: TrustedConfig,
    issue_reader: IssueMetadataReader,
    paths: Sequence[str] = (),
    scanner_provenance: ScannerProvenance | None = None,
) -> RoundOutcome:
    """Convenience wrapper around :meth:`FreshnessTracker.run_round`.

    The tracker performs the double read, the same-round Issue metadata read,
    the protected authorization call and the completion itself; callers cannot
    supply a fingerprint, read count, decision or completion token.
    """

    if not isinstance(tracker, FreshnessTracker):
        raise TypeError("tracker must be a FreshnessTracker")
    return tracker.run_round(
        reader=reader,
        expected=expected,
        ledger=ledger,
        verified=verified,
        trusted=trusted,
        issue_reader=issue_reader,
        paths=paths,
        scanner_provenance=scanner_provenance,
    )


class Watchdog:
    """Local hard stop that fires at a monotonic deadline.

    Constructed with no deadline it reports ``must_stop() is True``: absence of
    a proven deadline is not permission to continue.
    """

    def __init__(self, deadline: float | None, clock: MonotonicClock) -> None:
        if not hasattr(clock, "now"):
            raise TypeError("clock must provide now()")
        self._clock = clock
        self._deadline: float | None = None
        if deadline is not None:
            self.arm(deadline)

    def arm(self, deadline: float) -> float:
        """Arm (or re-arm) the watchdog at an absolute monotonic deadline."""

        value = _finite(deadline, IntakeReason.FRESHNESS_UNVERIFIED, "deadline")
        self._deadline = value
        return value

    @property
    def deadline(self) -> float | None:
        return self._deadline

    def remaining(self) -> float:
        if self._deadline is None:
            return 0.0
        return max(0.0, self._deadline - _clock_now(self._clock))

    def must_stop(self) -> bool:
        """``True`` when the round must stop now (no deadline counts as stop)."""

        if self._deadline is None:
            return True
        return _clock_now(self._clock) >= self._deadline
