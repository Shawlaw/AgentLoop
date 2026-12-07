"""Usage windows and fail-closed quota classification.

Threat boundary
---------------
Usage data arrives from an untrusted provider response.  The adapter models it
with a small, strict internal schema (``{"windows": [...]}``); the real Go
usage endpoint has **not** been verified (see the package README), so the
schema is a deliberate local contract rather than a claim about the wire.

Parsing rejects unknown/missing fields, duplicate JSON keys, non-finite
numbers, naive timestamps and non-monotonic reset times.  Classification is a
pure function of the response status, trusted headers, usage snapshot, clock
and policy, and it never falls back to pay-as-you-go: an unknown outcome is
``UNKNOWN`` with ``requires_manual_check=True``, not ``OK``.

Timeouts are represented by ``status=None`` and map to ``UNKNOWN`` with reason
``timeout`` (billed-ambiguous, never auto-retried).  A ``429`` uses the latest
applicable reset (``Retry-After`` and/or trusted usage resets); without any
trusted reset it returns a bounded backoff **and** demands a manual check.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Final

from ._headers import MAX_HEADER_NAME_CHARS, MAX_HEADER_VALUE_CHARS, MAX_RESPONSE_HEADERS
from ._json import MAX_USAGE_BYTES, JsonRejected, strict_load_object
from .errors import ConfigInvalid, ProtocolViolation

WINDOW_KINDS: Final = ("five_hour", "weekly", "monthly")
MAX_WINDOWS: Final = 3

REASON_OK: Final = "ok"
REASON_POSSIBLY_BILLED_TIMEOUT: Final = "POSSIBLY_BILLED_TIMEOUT"
#: Backwards-compatible alias: the classifier has always emitted one timeout
#: reason, and the stable code is now the ``ReasonCode`` value.
REASON_TIMEOUT: Final = REASON_POSSIBLY_BILLED_TIMEOUT
REASON_RATE_LIMITED: Final = "rate_limited"
REASON_RATE_LIMITED_NO_RESET: Final = "rate_limited_no_reset"
REASON_RETRY_AFTER_CLAMPED: Final = "retry_after_clamped"
REASON_QUOTA_EXHAUSTED: Final = "quota_exhausted"
REASON_USAGE_MISSING: Final = "usage.missing"

_WINDOW_KEYS: Final = frozenset({"kind", "remaining", "limit", "reset_at"})
_SNAPSHOT_KEYS: Final = frozenset({"windows"})
_WINDOW_INDEX: Final = {kind: index for index, kind in enumerate(WINDOW_KINDS)}
_RESET_RE: Final = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)
#: Only the IMF-fixdate form is accepted for Retry-After; obsolete RFC 850 /
#: asctime forms are rejected as untrusted (fail closed).  All components are
#: captured so the datetime is built literally (no numeric-year expansion).
_HTTP_DATE_RE: Final = re.compile(
    r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) ([A-Z][a-z]{2}) (\d{4}) "
    r"(\d{2}):(\d{2}):(\d{2}) GMT$"
)
_WEEKDAY_NAMES: Final = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTH_NUMBERS: Final = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}


def _safe_add_seconds(now: datetime, seconds: float) -> datetime | None:
    """Add a bounded delay, returning None when the timestamp is not representable."""

    try:
        return now + timedelta(seconds=seconds)
    except (OverflowError, ValueError):
        return None


def _require_utc_now(now: object, name: str) -> datetime:
    if not isinstance(now, datetime):
        raise ConfigInvalid(f"{name}:type")
    try:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ConfigInvalid(f"{name}:naive")
        return now.astimezone(timezone.utc)
    except (OverflowError, TypeError, ValueError):
        raise ConfigInvalid(f"{name}:range") from None


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigInvalid(f"{name}:type")
    return value


def _require_bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigInvalid(f"{name}:type")
    return value


def _require_policy_seconds(value: object, name: str, low: float, high: float) -> float:
    """Range-check a policy duration *before* float conversion can overflow."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigInvalid(f"policy.{name}:type")
    try:
        number = float(value)
    except (OverflowError, ValueError):
        raise ConfigInvalid(f"policy.{name}:range") from None
    if not math.isfinite(number):
        raise ConfigInvalid(f"policy.{name}:non_finite")
    if not low <= number <= high:
        raise ConfigInvalid(f"policy.{name}:range")
    return number


def _parse_reset(value: object) -> datetime:
    if not isinstance(value, str) or not _RESET_RE.fullmatch(value):
        raise ProtocolViolation("usage.reset_at")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise ProtocolViolation("usage.reset_at")
        return moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        # A shape-valid timestamp near the datetime boundary can overflow when
        # converted to UTC; it is not a usable reset value either way.
        raise ProtocolViolation("usage.reset_at") from None


@dataclass(frozen=True, slots=True)
class UsageWindow:
    """One quota window: ``remaining`` of ``limit`` units until ``reset_at``."""

    kind: str
    remaining: int
    limit: int
    reset_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in _WINDOW_INDEX:
            raise ConfigInvalid("window.kind")
        remaining = _require_int(self.remaining, "window.remaining")
        limit = _require_int(self.limit, "window.limit")
        if remaining < 0 or remaining > limit:
            raise ConfigInvalid("window.remaining")
        if limit <= 0:
            raise ConfigInvalid("window.limit")
        reset_at = _require_utc_now(self.reset_at, "window.reset_at")
        object.__setattr__(self, "reset_at", reset_at)

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0


@dataclass(frozen=True, slots=True)
class UsageSnapshot:
    """Strictly parsed usage for up to one window of each kind."""

    windows: tuple[UsageWindow, ...]

    def __post_init__(self) -> None:
        windows = self.windows
        if isinstance(windows, (str, bytes, bytearray)) or not isinstance(windows, (tuple, list)):
            raise ConfigInvalid("usage.windows.type")
        windows = tuple(windows)
        if not 1 <= len(windows) <= MAX_WINDOWS:
            raise ConfigInvalid("usage.windows.length")
        if any(not isinstance(window, UsageWindow) for window in windows):
            raise ConfigInvalid("usage.windows.item")
        kinds = [window.kind for window in windows]
        if len(set(kinds)) != len(kinds):
            raise ConfigInvalid("usage.windows.duplicate_kind")
        ordered = sorted(windows, key=lambda window: _WINDOW_INDEX[window.kind])
        for earlier, later in zip(ordered, ordered[1:]):
            if later.reset_at <= earlier.reset_at:
                raise ConfigInvalid("usage.reset_order")
        object.__setattr__(self, "windows", windows)

    @property
    def by_kind(self) -> dict[str, UsageWindow]:
        return {window.kind: window for window in self.windows}

    @property
    def any_exhausted(self) -> bool:
        return any(window.exhausted for window in self.windows)

    def get(self, kind: str) -> UsageWindow | None:
        for window in self.windows:
            if window.kind == kind:
                return window
        return None

    @classmethod
    def from_object(
        cls, obj: object, *, source: str = "usage"
    ) -> UsageSnapshot:
        """Parse an already-decoded usage object (wire schema check)."""

        if not isinstance(obj, Mapping):
            raise ProtocolViolation(f"{source}.type")
        if set(obj.keys()) != _SNAPSHOT_KEYS:
            raise ProtocolViolation(f"{source}.fields")
        raw_windows = obj["windows"]
        if not isinstance(raw_windows, list):
            raise ProtocolViolation(f"{source}.windows.type")
        if not 1 <= len(raw_windows) <= MAX_WINDOWS:
            raise ProtocolViolation(f"{source}.windows.length")

        parsed: list[UsageWindow] = []
        try:
            for raw_window in raw_windows:
                if not isinstance(raw_window, Mapping):
                    raise ProtocolViolation(f"{source}.window.type")
                if set(raw_window.keys()) != _WINDOW_KEYS:
                    raise ProtocolViolation(f"{source}.window.fields")
                parsed.append(
                    UsageWindow(
                        kind=raw_window["kind"],
                        remaining=raw_window["remaining"],
                        limit=raw_window["limit"],
                        reset_at=_parse_reset(raw_window["reset_at"]),
                    )
                )
            ordered = tuple(
                sorted(parsed, key=lambda window: _WINDOW_INDEX[window.kind])
            )
            return cls(windows=ordered)
        except ConfigInvalid as exc:
            raise ProtocolViolation(f"{source}.{exc.detail}") from None

    @classmethod
    def parse(
        cls, payload: str | bytes | bytearray, *, max_bytes: int = MAX_USAGE_BYTES
    ) -> UsageSnapshot:
        """Strictly decode a usage snapshot from untrusted bytes/text."""

        try:
            data = strict_load_object(payload, max_bytes=max_bytes)
        except JsonRejected as exc:
            raise ProtocolViolation(f"usage.{exc.detail}") from None
        return cls.from_object(data, source="usage")


class DecisionKind(str, Enum):
    """Outcome family for one provider response."""

    OK = "OK"
    RATE_LIMITED = "RATE_LIMITED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    AUTH_BLOCKED = "AUTH_BLOCKED"
    TRANSIENT = "TRANSIENT"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class QuotaPolicy:
    """Bounded retry policy; values are validated so no caller can lift limits.

    ``success_requires_usage`` is retained for API compatibility only.  The
    classifier is fail-closed: a successful response without usage is
    ``UNKNOWN`` with manual review under **every** policy, so the flag cannot
    be used to weaken the usage requirement.
    """

    bounded_backoff_s: float = 60.0
    max_retry_after_s: float = 86400.0
    success_requires_usage: bool = True

    def __post_init__(self) -> None:
        backoff = _require_policy_seconds(
            self.bounded_backoff_s, "bounded_backoff_s", 1.0, 3600.0
        )
        ceiling = _require_policy_seconds(
            self.max_retry_after_s, "max_retry_after_s", 60.0, 604800.0
        )
        if backoff > ceiling:
            raise ConfigInvalid("policy:order")
        object.__setattr__(self, "bounded_backoff_s", backoff)
        object.__setattr__(self, "max_retry_after_s", ceiling)
        _require_bool(self.success_requires_usage, "policy.success_requires_usage")


@dataclass(frozen=True, slots=True)
class QuotaDecision:
    """Pure classification result; callers map ``kind`` to an error or continue."""

    kind: DecisionKind
    retry_at: datetime | None
    requires_manual_check: bool
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, DecisionKind):
            raise ConfigInvalid("decision.kind")
        if self.retry_at is not None:
            retry_at = _require_utc_now(self.retry_at, "decision.retry_at")
            object.__setattr__(self, "retry_at", retry_at)
        _require_bool(self.requires_manual_check, "decision.requires_manual_check")
        if not isinstance(self.reason, str) or not 1 <= len(self.reason) <= 120:
            raise ConfigInvalid("decision.reason")


def _parse_retry_after(
    raw: object, now: datetime, policy: QuotaPolicy
) -> tuple[datetime | None, bool]:
    """Return ``(retry_at, clamped)``; untrusted or non-future values yield ``None``.

    A numeric delay of ``0`` is an explicit, trusted "retry now".  HTTP-date
    values must match the IMF-fixdate form and be strictly in the future;
    invalid/obsolete/expired dates are untrusted.  UTC conversion and the
    retry-time arithmetic are guarded so a boundary date cannot raise
    ``OverflowError`` out of a provider 429.
    """

    if not isinstance(raw, str) or not raw or not raw.isascii() or raw != raw.strip():
        return None, False
    delay: float
    if raw.isdigit():
        try:
            delay = float(raw)
        except (ValueError, OverflowError):
            return None, False
    else:
        match = _HTTP_DATE_RE.fullmatch(raw)
        if match is None:
            return None, False
        weekday, day, month_name, year, hour, minute, second = match.groups()
        month = _MONTH_NUMBERS.get(month_name.lower())
        if month is None:
            return None, False
        try:
            # Build from the literal four-digit year: ``parsedate_to_datetime``
            # expands years < 100 into 2000-range years, which would turn an
            # expired literal date into a future trusted reset.
            moment_utc = datetime(
                int(year),
                month,
                int(day),
                int(hour),
                int(minute),
                int(second),
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None, False
        if _WEEKDAY_NAMES[moment_utc.weekday()] != weekday:
            return None, False
        try:
            delay = (moment_utc - now).total_seconds()
        except (OverflowError, ValueError):
            return None, False
        if delay <= 0:
            return None, False
    clamped = False
    if delay > policy.max_retry_after_s:
        delay = policy.max_retry_after_s
        clamped = True
    retry_at = _safe_add_seconds(now, delay)
    if retry_at is None:
        return None, False
    return retry_at, clamped


def _retry_candidates(
    headers: Mapping[str, str],
    usage: UsageSnapshot | None,
    now: datetime,
    policy: QuotaPolicy,
) -> tuple[list[datetime], bool]:
    """Trusted future retry candidates only; expired resets are excluded."""

    candidates: list[datetime] = []
    clamped = False
    parsed, was_clamped = _parse_retry_after(headers.get("retry-after"), now, policy)
    if parsed is not None:
        candidates.append(parsed)
        clamped = was_clamped
    if usage is not None:
        candidates.extend(
            window.reset_at for window in usage.windows if window.reset_at > now
        )
    return candidates, clamped


def _normalize_headers(headers: object) -> dict[str, str]:
    if not isinstance(headers, Mapping):
        raise ConfigInvalid("classify.headers")
    if len(headers) > MAX_RESPONSE_HEADERS:
        raise ConfigInvalid("classify.headers:count")
    normalized: dict[str, str] = {}
    for index, (key, value) in enumerate(headers.items()):
        if index >= MAX_RESPONSE_HEADERS:
            raise ConfigInvalid("classify.headers:count")
        if not isinstance(key, str) or not isinstance(value, str):
            raise ConfigInvalid("classify.headers")
        if len(key) > MAX_HEADER_NAME_CHARS:
            raise ConfigInvalid("classify.headers:name_length")
        if len(value) > MAX_HEADER_VALUE_CHARS:
            raise ConfigInvalid("classify.headers:value_length")
        lowered = key.lower()
        if lowered in normalized:
            raise ConfigInvalid("classify.headers:duplicate")
        normalized[lowered] = value
    return normalized


def classify(
    status: int | None,
    headers: Mapping[str, str],
    usage: UsageSnapshot | None,
    now: datetime,
    policy: QuotaPolicy,
) -> QuotaDecision:
    """Classify one provider outcome into a :class:`QuotaDecision`.

    ``status=None`` means the transport timed out and yields a stable
    ``POSSIBLY_BILLED_TIMEOUT`` reason.  ``status=200`` without usage is always
    ``UNKNOWN`` with manual review (fail-closed, regardless of policy).
    """

    now_utc = _require_utc_now(now, "classify.now")
    header_map = _normalize_headers(headers)
    if not isinstance(policy, QuotaPolicy):
        raise ConfigInvalid("classify.policy")
    if usage is not None and not isinstance(usage, UsageSnapshot):
        raise ConfigInvalid("classify.usage")
    if status is not None and (
        isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599
    ):
        raise ConfigInvalid("classify.status")

    if status is None:
        return QuotaDecision(DecisionKind.UNKNOWN, None, True, REASON_POSSIBLY_BILLED_TIMEOUT)
    if status in (401, 403):
        return QuotaDecision(DecisionKind.AUTH_BLOCKED, None, False, f"status:{status}")
    if status == 429:
        candidates, clamped = _retry_candidates(header_map, usage, now_utc, policy)
        retry_at = max(candidates) if candidates else None
        if usage is not None and usage.any_exhausted:
            manual = clamped or retry_at is None
            return QuotaDecision(
                DecisionKind.QUOTA_EXHAUSTED, retry_at, manual, REASON_QUOTA_EXHAUSTED
            )
        if retry_at is not None:
            reason = REASON_RETRY_AFTER_CLAMPED if clamped else REASON_RATE_LIMITED
            return QuotaDecision(DecisionKind.RATE_LIMITED, retry_at, clamped, reason)
        bounded_backoff = _safe_add_seconds(now_utc, policy.bounded_backoff_s)
        return QuotaDecision(
            DecisionKind.RATE_LIMITED,
            bounded_backoff,
            True,
            REASON_RATE_LIMITED_NO_RESET,
        )
    if 500 <= status <= 599:
        return QuotaDecision(DecisionKind.TRANSIENT, None, False, f"status:{status}")
    if status == 200:
        if usage is None:
            return QuotaDecision(DecisionKind.UNKNOWN, None, True, REASON_USAGE_MISSING)
        return QuotaDecision(DecisionKind.OK, None, False, REASON_OK)
    return QuotaDecision(DecisionKind.UNKNOWN, None, True, f"status:{status}")


__all__ = [
    "WINDOW_KINDS",
    "MAX_WINDOWS",
    "REASON_OK",
    "REASON_POSSIBLY_BILLED_TIMEOUT",
    "REASON_TIMEOUT",
    "REASON_RATE_LIMITED",
    "REASON_RATE_LIMITED_NO_RESET",
    "REASON_RETRY_AFTER_CLAMPED",
    "REASON_QUOTA_EXHAUSTED",
    "REASON_USAGE_MISSING",
    "UsageWindow",
    "UsageSnapshot",
    "DecisionKind",
    "QuotaPolicy",
    "QuotaDecision",
    "classify",
]
