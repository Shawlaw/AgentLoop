"""Active-authorization freshness: 30 s revalidation, 60 s hard expiry (A02).

Threat boundary
---------------
A webhook can be lost or delayed, and a maintainer can edit the body or revoke
at any moment.  Therefore authorization validity is *not* refreshed by events,
ledger heartbeats, new tokens or process restarts.  It is established only by a
successful, same-fingerprint double read and is anchored to the *start* of that
round on a monotonic clock:

* a round that starts at ``t`` may establish validity until ``t + 60 s``;
* the next revalidation is due at ``t + 30 s``;
* a failed, timed-out or rate-limited revalidation does not extend the window;
* an observed fingerprint change invalidates the window immediately;
* a restart (or unknown clock state) has no window until a new double read;
* capabilities (broker/publisher tokens) never outlive the remaining validity
  and are bound to the authorization revision that was revalidated;
* late results from an older revision or after expiry are discarded.

Cross-process transfer must subtract transport time: the receiver anchors the
deadline to its own request start, so a slow response cannot postpone the
watchdog.  The :class:`Watchdog` is the last line of defence: when it fires the
round is stopped even if no notification ever arrived.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

from .errors import IntakeError, IntakeReason
from .fingerprint import HistoryFingerprint

__all__ = [
    "AuthorizationWindow",
    "Capability",
    "DEFAULT_MAX_VALIDITY_S",
    "DEFAULT_REVALIDATE_AFTER_S",
    "FreshnessTracker",
    "MonotonicClock",
    "RoundOutcome",
    "RoundToken",
    "Watchdog",
    "accept",
    "is_valid",
    "issue_capability",
    "remaining",
    "remaining_from_receiver_start",
    "revalidate_due_at",
    "should_accept_late_result",
]

#: A successful round keeps the authoritative fingerprint valid this long.
DEFAULT_MAX_VALIDITY_S: Final[float] = 60.0
#: An active task starts the next revalidation this long after a round started.
DEFAULT_REVALIDATE_AFTER_S: Final[float] = 30.0

_ROLE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,31}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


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


@dataclass(frozen=True)
class RoundToken:
    """Identity of one revalidation round, anchored at its monotonic start."""

    round_id: int
    started_at: float

    def __post_init__(self) -> None:
        if isinstance(self.round_id, bool) or not isinstance(self.round_id, int) or self.round_id < 1:
            raise ValueError("round_id must be a positive integer")
        _finite(self.started_at, IntakeReason.FRESHNESS_UNVERIFIED, "token_started_at")


@dataclass(frozen=True)
class AuthorizationWindow:
    """Validity window created by one successful double read.

    ``authorization_revision`` binds the window to the approval revision that
    was revalidated; capabilities may not be issued for any other revision and
    an unbound window (``None``) can never issue one.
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
        if valid_until < started:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_inverted")
        object.__setattr__(self, "started_at", started)
        object.__setattr__(self, "valid_until", valid_until)
        object.__setattr__(self, "edit_ids", tuple(self.edit_ids))
        if self.authorization_revision is not None and (
            isinstance(self.authorization_revision, bool)
            or not isinstance(self.authorization_revision, int)
            or self.authorization_revision < 1
        ):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_revision")


@dataclass(frozen=True)
class RoundOutcome:
    """Result of :meth:`FreshnessTracker.complete_round`.

    ``window`` is the window in force *after* the call (the retained window on
    failure).  ``extended`` says whether this round established validity; a
    ``reason`` always means it did not.
    """

    round_id: int
    completed_at: float
    window: AuthorizationWindow | None
    extended: bool
    fingerprint_changed: bool
    reason: IntakeReason | None
    detail: str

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


def is_valid(window: AuthorizationWindow | None, now: float) -> bool:
    """Whether ``window`` still authorizes work at monotonic time ``now``.

    Expiry is exclusive (``now < valid_until``): at exactly ``started_at + 60``
    the window is dead.  A clock that moved backwards invalidates the window.
    """

    if not isinstance(window, AuthorizationWindow):
        return False
    check_time = _finite(now, IntakeReason.FRESHNESS_UNVERIFIED, "now")
    return window.started_at <= check_time < window.valid_until


def remaining(window: AuthorizationWindow | None, now: float) -> float:
    """Seconds of validity left, never negative."""

    if not isinstance(window, AuthorizationWindow):
        return 0.0
    check_time = _finite(now, IntakeReason.FRESHNESS_UNVERIFIED, "now")
    if not is_valid(window, check_time):
        return 0.0
    return max(0.0, window.valid_until - check_time)


def revalidate_due_at(token: RoundToken, revalidate_after_s: float = DEFAULT_REVALIDATE_AFTER_S) -> float:
    """Monotonic time at which the next revalidation round must start."""

    if not isinstance(token, RoundToken):
        raise TypeError("token must be a RoundToken")
    delay = _finite(revalidate_after_s, IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_s")
    if delay < 0:
        raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_s")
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


def issue_capability(
    role: str,
    revision: int,
    window: AuthorizationWindow | None,
    now: float,
    requested_ttl: float,
) -> Capability:
    """Mint a capability valid for ``min(requested_ttl, remaining window)``.

    Raises ``CAPABILITY_REVOKED`` when the window is unbound to a revision or
    binds a different revision, ``FRESHNESS_EXPIRED`` once the window is dead
    and ``CAPABILITY_INVALID`` for malformed arguments.
    """

    _validate_role(role)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "revision")
    ttl = _finite(requested_ttl, IntakeReason.CAPABILITY_INVALID, "requested_ttl")
    if ttl <= 0.0:
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "requested_ttl")
    if not isinstance(window, AuthorizationWindow):
        raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_missing")
    if window.authorization_revision is None:
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_unbound")
    if revision != window.authorization_revision:
        # A capability for another revision is a revoked authority.
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "revision_mismatch")
    check_time = _finite(now, IntakeReason.FRESHNESS_EXPIRED, "now")
    if not is_valid(window, check_time):
        raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
    available = remaining(window, check_time)
    effective_ttl = min(ttl, available)
    if effective_ttl <= 0.0:
        raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
    return Capability(
        role=role,
        authorization_revision=revision,
        round_id=window.round_id,
        fingerprint_sha256=window.fingerprint_sha256,
        issued_at=check_time,
        expires_at=check_time + effective_ttl,
    )


def accept(
    role: str,
    revision: int,
    window: AuthorizationWindow | None,
    now: float,
) -> float:
    """Accept a request for ``role``/``revision``; return remaining seconds.

    Same decision as :func:`issue_capability`: unbound or mismatched revision is
    ``CAPABILITY_REVOKED``, a dead window is ``FRESHNESS_EXPIRED``.
    """

    _validate_role(role)
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise IntakeError(IntakeReason.CAPABILITY_INVALID, "revision")
    if not isinstance(window, AuthorizationWindow):
        raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "window_missing")
    if window.authorization_revision is None:
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "window_unbound")
    if revision != window.authorization_revision:
        raise IntakeError(IntakeReason.CAPABILITY_REVOKED, "revision_mismatch")
    check_time = _finite(now, IntakeReason.FRESHNESS_EXPIRED, "now")
    if not is_valid(window, check_time):
        raise IntakeError(IntakeReason.FRESHNESS_EXPIRED, "window_expired")
    return remaining(window, check_time)


def should_accept_late_result(
    window: AuthorizationWindow | None,
    result_revision: int,
    now: float,
) -> bool:
    """Whether a late result may still be accepted (otherwise discard it).

    Late results from an old revision (revocation/new approval) or produced
    after the window died must be dropped, never recorded as authoritative.
    """

    if not isinstance(window, AuthorizationWindow) or window.authorization_revision is None:
        return False
    if isinstance(result_revision, bool) or not isinstance(result_revision, int):
        return False
    if result_revision != window.authorization_revision:
        return False
    return is_valid(window, now)


class FreshnessTracker:
    """Per-task freshness state for one control process.

    The tracker is deliberately clock-injected and holds only derived state:
    deleting the object (process restart) loses the window, which is the
    required fail-closed behaviour.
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
        if self._revalidate_after_s < 0.0:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "revalidate_after_s")
        if self._max_validity_s <= 0.0 or self._revalidate_after_s > self._max_validity_s:
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "max_validity_s")
        self._next_round_id = 0
        self._pending: RoundToken | None = None
        self._window: AuthorizationWindow | None = None

    # -- state ---------------------------------------------------------
    def begin_round(self) -> RoundToken:
        """Start a revalidation round anchored at ``clock.now()``."""

        started_at = _clock_now(self._clock)
        self._next_round_id += 1
        token = RoundToken(round_id=self._next_round_id, started_at=started_at)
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
    def is_valid(self, window: AuthorizationWindow | None, now: float) -> bool:
        return is_valid(window, now)

    def remaining(self, window: AuthorizationWindow | None, now: float) -> float:
        return remaining(window, now)

    def revalidate_due_at(self, token: RoundToken) -> float:
        return revalidate_due_at(token, self._revalidate_after_s)

    def revalidation_due(self, now: float | None = None) -> bool:
        """Whether a revalidation round must start now (no window counts as due)."""

        if self._window is None:
            return True
        check_time = _clock_now(self._clock) if now is None else _finite(
            now, IntakeReason.FRESHNESS_UNVERIFIED, "now"
        )
        return check_time >= self._window.started_at + self._revalidate_after_s

    def issue_capability(
        self,
        role: str,
        revision: int,
        window: AuthorizationWindow | None,
        now: float,
        requested_ttl: float,
    ) -> Capability:
        return issue_capability(role, revision, window, now, requested_ttl)

    def accept(self, role: str, revision: int, window: AuthorizationWindow | None, now: float) -> float:
        return accept(role, revision, window, now)

    def should_accept_late_result(
        self,
        window: AuthorizationWindow | None,
        result_revision: int,
        now: float,
    ) -> bool:
        return should_accept_late_result(window, result_revision, now)

    # -- completion ----------------------------------------------------
    def complete_round(
        self,
        token: RoundToken,
        fingerprint: HistoryFingerprint,
        ok: bool,
        *,
        authorization_revision: int | None = None,
    ) -> RoundOutcome:
        """Finish a round and update the window according to the outcome.

        * stale/duplicate token -> ``FRESHNESS_ROUND_INVALID``, nothing changes;
        * ``ok`` false (timeout, rate limit, read failure) -> the old window is
          kept but never extended, ``FRESHNESS_UNVERIFIED``;
        * successful read with a different fingerprint -> the window is dropped
          immediately, ``HISTORY_DRIFT``;
        * successful read with the same fingerprint -> a new window until
          ``token.started_at + 60 s``, bound to ``authorization_revision``.
        """

        if not isinstance(token, RoundToken):
            raise TypeError("token must be a RoundToken")
        if not isinstance(ok, bool):
            raise TypeError("ok must be a bool")
        completed_at = _clock_now(self._clock)

        if self._pending is None or token != self._pending:
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=self._window,
                extended=False,
                fingerprint_changed=False,
                reason=IntakeReason.FRESHNESS_ROUND_INVALID,
                detail="stale_round",
            )
        self._pending = None

        if not ok:
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=self._window,
                extended=False,
                fingerprint_changed=False,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail="revalidation_failed",
            )
        if not isinstance(fingerprint, HistoryFingerprint):
            # A success claim without an authoritative fingerprint is not
            # evidence; drop any window rather than keep trusting it.
            self._window = None
            return RoundOutcome(
                round_id=token.round_id,
                completed_at=completed_at,
                window=None,
                extended=False,
                fingerprint_changed=True,
                reason=IntakeReason.FRESHNESS_UNVERIFIED,
                detail="fingerprint_missing",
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
                reason=IntakeReason.HISTORY_DRIFT,
                detail="fingerprint_changed",
            )

        window = AuthorizationWindow(
            round_id=token.round_id,
            started_at=token.started_at,
            valid_until=token.started_at + self._max_validity_s,
            fingerprint_sha256=fingerprint.fingerprint_sha256,
            body_sha256=fingerprint.body_sha256,
            edit_ids=tuple(fingerprint.edit_ids),
            authorization_revision=authorization_revision,
        )
        self._window = window
        return RoundOutcome(
            round_id=token.round_id,
            completed_at=completed_at,
            window=window,
            extended=True,
            fingerprint_changed=False,
            reason=None,
            detail="",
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
