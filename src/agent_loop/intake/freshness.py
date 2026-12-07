"""Active-authorization freshness: 30 s revalidation, 60 s hard expiry (A02, R3).

Threat boundary
---------------
A webhook can be lost or delayed, and a maintainer can edit the body or revoke
at any moment.  Therefore authorization validity is *not* refreshed by events,
ledger heartbeats, new tokens or process restarts.  It is established only by a
successful round that proves three things at once:

* a **double read** of the authoritative Issue history completed inside the
  round window (``read_consensus``);
* the **current ledger head** authorized that exact fingerprint through the
  protected :func:`agent_loop.intake.authorization.authorize` gate (which also
  consumed the authoritative Issue author/state metadata);
* the round finished in time: the completion is measured on the tracker's own
  injected clock, anchored at the round start, against an **exclusive** deadline.

Only :func:`run_round` should drive the state machine.  :meth:`FreshnessTracker.complete_round`
accepts a tracker-bound single-use token plus the round's outcome; it mints the
:class:`RoundVerification` record itself, so a caller cannot manufacture an
"ok" proof, replay a round across trackers or submit a pre-round fingerprint.

Authority-bearing operations (:meth:`issue_capability`, :meth:`accept`,
:meth:`should_accept_late_result`, :meth:`complete_round`) always use the
tracker's *current* window and the injected clock; there is no parameter through
which a caller can supply a window or a timestamp.  Stateless calculations live
in clearly named pure helpers (:func:`window_is_valid`,
:func:`window_remaining`, :func:`capability_deadline`,
:func:`result_is_timely`).

Rules:

* a round that starts at ``t`` may establish validity until ``t + 60 s``;
* the next revalidation is due at ``t + 30 s`` and no configuration may exceed
  those ceilings;
* a failed, timed-out or rate-limited revalidation does not extend the window;
* an observed fingerprint/authority change invalidates it immediately;
* a restart (or unknown clock state) has no window until a new double read;
* capabilities are bound to the revalidated authorization revision and never
  outlive the remaining validity;
* diagnostics are fixed identifiers: reader or ledger text never reaches an
  outcome, a representation or an exception message.

Cross-process transfer must subtract transport time: the receiver anchors the
deadline to its own request start, so a slow response cannot postpone the
watchdog.  The :class:`Watchdog` is the last line of defence: when it fires the
round is stopped even if no notification ever arrived.
"""

from __future__ import annotations

import math
import re
import secrets
from dataclasses import dataclass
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
    read_consensus,
)
from .identity import IssueMetadata, ScannerProvenance, TrustedConfig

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

#: Fixed diagnostic identifiers.  Untrusted text (reader messages, ledger
#: details) is never copied into these values.
_DETAIL_TRANSIENT = "transient_read_failure"
_DETAIL_INVALIDATED = "invalidated_{reason}"
_DETAIL_STALE_ROUND = "stale_round"
_DETAIL_EVIDENCE_ROUND = "evidence_round"
_DETAIL_CONSENSUS = "consensus_unproven"
_DETAIL_TIMELY = "round_not_timely"
_DETAIL_AUTHORIZATION = "authorization_mismatch"
_DETAIL_DRIFT = "fingerprint_changed"
_DETAIL_UNVERIFIED = "unverified_round"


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


def _validate_role(role: object) -> str:
    if not isinstance(role, str) or not _ROLE_RE.match(role):
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "role")
    return role


def _invalidate_detail(reason: IntakeReason) -> str:
    return _DETAIL_INVALIDATED.format(reason=reason.value.lower())


@dataclass(frozen=True)
class RoundToken:
    """Identity of one revalidation round, bound to its issuing tracker.

    ``tracker_nonce`` makes a token from another tracker instance unusable even
    when round numbers and clocks happen to coincide.
    """

    round_id: int
    started_at: float
    tracker_nonce: str

    def __post_init__(self) -> None:
        if isinstance(self.round_id, bool) or not isinstance(self.round_id, int) or self.round_id < 1:
            raise ValueError("round_id must be a positive integer")
        _finite(self.started_at, IntakeReason.FRESHNESS_UNVERIFIED, "token_started_at")
        if not isinstance(self.tracker_nonce, str) or not self.tracker_nonce:
            raise ValueError("tracker_nonce must be a non-empty string")


@dataclass(frozen=True)
class AuthorizationWindow:
    """Validity window created by one verified successful round.

    ``authorization_revision`` binds the window to the approval revision that
    was revalidated; capabilities may not be issued for any other revision and
    an unbound window (``None``) can never issue one.  A window longer than
    :data:`MAX_VALIDITY_S` is rejected at construction, including windows built
    outside the tracker.
    """

    round_id: int
    started_at: float
    valid_until: float
    fingerprint_sha256: str
    body_sha256: str
    edit_ids: tuple[str, ...]
    authorization_revision: int | None

    def __post_init__(self) -> None:
        if not isinstance(self.fingerprint_sha256, str) or not _DIGEST_RE.match(self.fingerprint_sha256):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_fingerprint")
        if not isinstance(self.body_sha256, str) or not _DIGEST_RE.match(self.body_sha256):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_body_digest")
        started = _finite(self.started_at, IntakeReason.FRESHNESS_UNVERIFIED, "window_started_at")
        valid_until = _finite(self.valid_until, IntakeReason.FRESHNESS_UNVERIFIED, "window_valid_until")
        if valid_until <= started:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_inverted")
        if valid_until - started > MAX_VALIDITY_S:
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

    It is not an authorization input: :meth:`FreshnessTracker.complete_round`
    creates it from its own state and the round arguments, and no public API
    consumes it.  Direct construction, copying and pickling are rejected.
    """

    __slots__ = ("_fields",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("RoundVerification is minted by FreshnessTracker.complete_round")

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
    """Result of :meth:`FreshnessTracker.complete_round`.

    ``window`` is the window in force *after* the call (the retained window on a
    transient failure).  ``extended`` says whether this round established
    validity; ``invalidated`` says the window was dropped because a version or
    authority change (or an untrustworthy read) was observed.  ``detail`` is a
    fixed identifier, never reader/ledger text.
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
    """Short-lived capability bound to a revision and a freshness deadline."""

    role: str
    authorization_revision: int
    round_id: int
    fingerprint_sha256: str
    issued_at: float
    expires_at: float

    @property
    def ttl(self) -> float:
        return self.expires_at - self.issued_at


# ---------------------------------------------------------------------------
# stateless calculations (no authority)
# ---------------------------------------------------------------------------


def window_is_valid(window: AuthorizationWindow | None, now: float) -> bool:
    """Whether ``window`` would authorize work at monotonic time ``now``.

    Expiry is exclusive (``now < valid_until``): at exactly ``started_at + 60``
    the window is dead.  A clock that moved backwards invalidates the window.
    This is a pure calculation; capability decisions go through the tracker.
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
    """Return the absolute deadline a capability would get (pure calculation).

    ``min(requested_ttl, remaining validity)``, anchored at ``now``.  Raises for
    a missing/dead window or malformed TTL; no capability is issued here.
    """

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
    """Whether a late result may still be accepted (pure calculation).

    Late results from an old revision (revocation/new approval) or produced
    after the window died must be dropped, never recorded as authoritative.
    """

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


def _mint_capability(
    role: str,
    revision: int,
    window: AuthorizationWindow,
    now: float,
    requested_ttl: float,
) -> Capability:
    """Private capability minting; only the tracker's current window is used."""

    _validate_role(role)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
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
    )


# ---------------------------------------------------------------------------
# tracker
# ---------------------------------------------------------------------------


class FreshnessTracker:
    """Per-task freshness state for one control process.

    The tracker is deliberately clock-injected and holds only derived state:
    deleting the object (process restart) loses the window, which is the
    required fail-closed behaviour.  Authority-bearing operations never accept a
    caller-supplied window or timestamp; they use the tracker's current window
    and its injected clock.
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
        self._next_round_id = 0
        self._pending: RoundToken | None = None
        self._window: AuthorizationWindow | None = None

    # -- state ---------------------------------------------------------
    def now(self) -> float:
        """Current monotonic time from the injected clock."""

        return _clock_now(self._clock)

    def begin_round(self) -> RoundToken:
        """Start a revalidation round anchored at ``clock.now()``."""

        started_at = _clock_now(self._clock)
        self._next_round_id += 1
        token = RoundToken(
            round_id=self._next_round_id,
            started_at=started_at,
            tracker_nonce=self._nonce,
        )
        self._pending = token
        return token

    def current_window(self) -> AuthorizationWindow | None:
        return self._window

    def pending_round(self) -> RoundToken | None:
        return self._pending

    def restart(self) -> None:
        """Simulate a process restart: all clock-derived state is dropped."""

        self._window = None
        self._pending = None
        self._next_round_id += 1

    # -- pure helpers mirrored on the tracker --------------------------
    def revalidate_due_at(self, token: RoundToken) -> float:
        return revalidate_due_at(token, self._revalidate_after_s)

    def revalidation_due(self) -> bool:
        """Whether a revalidation round must start now (no window counts as due)."""

        if self._window is None:
            return True
        return self.now() >= self._window.started_at + self._revalidate_after_s

    # -- authority-bearing operations (tracker window + injected clock) --
    def issue_capability(self, role: str, revision: int, requested_ttl: float) -> Capability:
        window = self._window
        if window is None:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_absent")
        return _mint_capability(role, revision, window, self.now(), requested_ttl)

    def accept(self, role: str, revision: int) -> float:
        window = self._window
        if window is None:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_absent")
        _validate_role(role)
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise IntakeError(IntakeReason.CAPABILITY_INVALID, "revision")
        if window.authorization_revision is None:
            raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_unbound")
        if revision != window.authorization_revision:
            raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "revision_mismatch")
        check_time = self.now()
        if not window_is_valid(window, check_time):
            raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
        return window_remaining(window, check_time)

    def should_accept_late_result(self, result_revision: int) -> bool:
        window = self._window
        if window is None:
            return False
        return result_is_timely(window, result_revision, self.now())

    # -- completion ----------------------------------------------------
    def complete_round(
        self,
        token: RoundToken,
        *,
        fingerprint: HistoryFingerprint | None = None,
        reader_reads: int = 0,
        decision: AuthorizationDecision | None = None,
        failure: IntakeReason | None = None,
        invalidate: IntakeReason | None = None,
    ) -> RoundOutcome:
        """Finish a round with exactly one of: verified success, transient failure, invalidation.

        * success (``fingerprint`` + ``decision``) -> a new window until
          ``token.started_at + 60 s`` (exclusive), provided the round was timely
          on the injected clock, the double read is proven and the decision is a
          success for this exact fingerprint/version;
        * ``failure`` (only ``EDIT_HISTORY_UNAVAILABLE`` is transient) -> the old
          window is kept but never extended; any other reason invalidates;
        * ``invalidate`` (observed version or authority change) -> the window is
          dropped immediately.

        The token is single-use and must belong to this tracker; every rejection
        carries a fixed diagnostic identifier.
        """

        if not isinstance(token, RoundToken):
            raise TypeError("token must be a RoundToken")
        success = fingerprint is not None or decision is not None
        modes = [success, failure is not None, invalidate is not None]
        if sum(modes) != 1:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "completion_mode")
        if success and (fingerprint is None or decision is None):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "completion_mode")
        if failure is not None and not isinstance(failure, IntakeReason):
            raise TypeError("failure must be an IntakeReason")
        if invalidate is not None and not isinstance(invalidate, IntakeReason):
            raise TypeError("invalidate must be an IntakeReason")
        if decision is not None and not isinstance(decision, AuthorizationDecision):
            raise TypeError("decision must be an AuthorizationDecision")
        if fingerprint is not None and not isinstance(fingerprint, HistoryFingerprint):
            raise TypeError("fingerprint must be a HistoryFingerprint")

        completed_at = _clock_now(self._clock)
        pending = self._pending
        if (
            pending is None
            or token.tracker_nonce != self._nonce
            or token.round_id != pending.round_id
            or token.started_at != pending.started_at
        ):
            # Cross-tracker replay and duplicate/never-begun rounds land here.
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=self._window,
                extended=False,
                fingerprint_changed=False,
                invalidated=False,
                reason=IntakeReason.FRESHNESS_ROUND_INVALID,
                detail=_DETAIL_STALE_ROUND,
            )
        # Single use: consume the pending round before evaluating it.
        self._pending = None

        if failure is not None:
            if failure is not IntakeReason.EDIT_HISTORY_UNAVAILABLE:
                # Only explicitly transient failures may retain the window.
                self._window = None
                return RoundOutcome(
                    round_id=token.round_id,
                    completed_at=completed_at,
                    window=None,
                    extended=False,
                    fingerprint_changed=False,
                    invalidated=True,
                    reason=failure,
                    detail=_invalidate_detail(failure),
                )
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=self._window,
                extended=False,
                fingerprint_changed=False,
                invalidated=False,
                reason=IntakeReason.EDIT_HISTORY_UNAVAILABLE,
                detail=_DETAIL_TRANSIENT,
            )
        if invalidate is not None:
            self._window = None
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=True,
                invalidated=True,
                reason=invalidate,
                detail=_invalidate_detail(invalidate),
            )

        assert fingerprint is not None and decision is not None  # mode narrowing
        if isinstance(reader_reads, bool) or not isinstance(reader_reads, int) or reader_reads < 2:
            # Not a proven double read: fail the round and drop any window.
            self._window = None
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=False,
                invalidated=True,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail=_DETAIL_CONSENSUS,
            )
        deadline = token.started_at + self._max_validity_s
        if not (token.started_at <= completed_at < deadline):
            # Measured on the injected clock, exclusive at the deadline: a round
            # that finishes at/after its own validity deadline cannot renew.
            self._window = None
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
            # The round did not produce a successful evaluation of this exact
            # version and revision: drop the window rather than trust it.
            self._window = None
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

        evidence = RoundVerification._issue(
            {
                "tracker_nonce": self._nonce,
                "round_id": token.round_id,
                "started_at": token.started_at,
                "completed_at": completed_at,
                "reader_reads": reader_reads,
                "fingerprint_sha256": fingerprint.fingerprint_sha256,
                "body_sha256": fingerprint.body_sha256,
                "edit_ids": tuple(fingerprint.edit_ids),
                "authorization_revision": decision.authorization_revision,
                "decision_ok": True,
            }
        )

        previous = self._window
        if previous is not None and previous.fingerprint_sha256 != fingerprint.fingerprint_sha256:
            self._window = None
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=True,
                invalidated=True,
                reason=IntakeReason.HISTORY_DRIFT,
                detail=_DETAIL_DRIFT,
                evidence=evidence,
            )

        window = AuthorizationWindow(
            round_id=token.round_id,
            started_at=token.started_at,
            valid_until=token.started_at + self._max_validity_s,
            fingerprint_sha256=fingerprint.fingerprint_sha256,
            body_sha256=fingerprint.body_sha256,
            edit_ids=tuple(fingerprint.edit_ids),
            authorization_revision=decision.authorization_revision,
        )
        self._window = window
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
    tracker: FreshnessTracker,
    *,
    reader: HistoryReader,
    expected: HistoryExpectation,
    ledger: AuthorizationLedger,
    verified: VerifiedTask,
    issue_meta: IssueMetadata,
    trusted: TrustedConfig,
    paths: Sequence[str] = (),
    scanner_provenance: ScannerProvenance | None = None,
) -> RoundOutcome:
    """Execute one complete revalidation round against the protected sources.

    The round starts on the tracker clock, performs the authoritative double
    read, asks the protected authorization gate (ledger head + authoritative
    Issue metadata + current anchors) whether the version is covered, and only
    then reports the outcome to :meth:`FreshnessTracker.complete_round`.
    Transient read failures keep the old window unrenewed; an untrusted history,
    a missing/revoked/stale approval or an observed change invalidates it.  All
    outcome details are fixed identifiers.
    """

    if not isinstance(tracker, FreshnessTracker):
        raise TypeError("tracker must be a FreshnessTracker")
    token = tracker.begin_round()
    try:
        fingerprint = read_consensus(reader, expected)
    except IntakeError as exc:
        if exc.reason is IntakeReason.EDIT_HISTORY_UNAVAILABLE:
            return tracker.complete_round(token, failure=IntakeReason.EDIT_HISTORY_UNAVAILABLE)
        return tracker.complete_round(token, invalidate=exc.reason)

    try:
        decision = authorize(
            ledger,
            verified=verified,
            fingerprint=fingerprint,
            issue_meta=issue_meta,
            trusted=trusted,
            now=tracker.now(),
            scanner_provenance=scanner_provenance,
            paths=paths,
        )
    except IntakeError as exc:
        # Missing record / malformed capability / ledger error: no authority.
        return tracker.complete_round(token, invalidate=exc.reason)
    except Exception:
        # A ledger/backend failure is translated to a fixed reason: its text is
        # never exposed through the outcome or an exception message.
        return tracker.complete_round(token, invalidate=IntakeReason.AUTHORIZATION_MISSING)
    if not decision.ok:
        return tracker.complete_round(
            token, invalidate=decision.reason or IntakeReason.AUTHORIZATION_STALE
        )
    return tracker.complete_round(
        token,
        fingerprint=fingerprint,
        reader_reads=2,
        decision=decision,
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
