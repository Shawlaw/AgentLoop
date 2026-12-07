"""Stable failure taxonomy for the OpenCode Go provider adapter.

Threat boundary
---------------
Everything produced here may be copied into control-plane logs, evidence and
state.  ``ProviderError.detail`` therefore carries only short fixed field
names or numeric identifiers (for example ``status:429``); it must never
carry prompts, credentials, session identifiers, capability tokens or
response bodies.  :func:`_sanitize` enforces the mechanical part of that rule
(printable ASCII only, bounded length).  Callers remain responsible for never
passing untrusted content as the detail.

The reason codes are the public contract used by A05/A07 and by the evidence
files.  They are stable identifiers, not prose: code should compare
``exc.reason`` and never parse ``str(exc)``.
"""

from __future__ import annotations

from enum import Enum
from typing import Final

MAX_DETAIL_CHARS: Final = 200


class ReasonCode(str, Enum):
    """Stable machine-readable failure reasons.

    The first block is required by the A01 brief; ``CONFIG_INVALID`` and
    ``HEADER_FORBIDDEN`` are adapter-internal additions for failures that have
    no wire-level meaning (bad pin files, caller attempting to inject a
    reserved header).
    """

    PIN_UNVERIFIED = "PIN_UNVERIFIED"
    MODEL_NOT_ALLOWED = "MODEL_NOT_ALLOWED"
    ORIGIN_NOT_ALLOWED = "ORIGIN_NOT_ALLOWED"
    TLS_REQUIRED = "TLS_REQUIRED"
    REDIRECT_REFUSED = "REDIRECT_REFUSED"
    REQUEST_TOO_LARGE = "REQUEST_TOO_LARGE"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    PROTOCOL_VIOLATION = "PROTOCOL_VIOLATION"
    AUTH_BLOCKED = "AUTH_BLOCKED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    RATE_LIMITED = "RATE_LIMITED"
    TRANSIENT_UPSTREAM = "TRANSIENT_UPSTREAM"
    POSSIBLY_BILLED_TIMEOUT = "POSSIBLY_BILLED_TIMEOUT"
    UNKNOWN_USAGE = "UNKNOWN_USAGE"
    CONFIG_INVALID = "CONFIG_INVALID"
    HEADER_FORBIDDEN = "HEADER_FORBIDDEN"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"


def _sanitize(detail: str) -> str:
    """Reduce ``detail`` to printable ASCII of bounded length.

    This is a defence-in-depth guard for log/evidence consumers; it is not a
    secret scanner.  Only constants and numeric IDs may be passed in.
    """

    if not isinstance(detail, str):
        raise TypeError("ProviderError.detail must be a str")
    out = []
    for char in detail:
        code = ord(char)
        out.append(char if 0x20 <= code <= 0x7E else "?")
    return "".join(out)[:MAX_DETAIL_CHARS]


class ProviderError(Exception):
    """Base class carrying a :class:`ReasonCode` and a sanitized detail."""

    def __init__(self, reason: ReasonCode, detail: str = "") -> None:
        if not isinstance(reason, ReasonCode):
            raise TypeError("ProviderError.reason must be a ReasonCode")
        self.reason = reason
        self.detail = _sanitize(detail)
        message = reason.value if not self.detail else f"{reason.value}:{self.detail}"
        super().__init__(message)

    def to_dict(self) -> dict[str, str]:
        """Return a log-safe representation (no payload, no credentials)."""

        return {"reason": self.reason.value, "detail": self.detail}


def _subclass(reason: ReasonCode) -> type[ProviderError]:
    """Build a fixed-reason :class:`ProviderError` subclass."""

    def __init__(self, detail: str = "") -> None:
        ProviderError.__init__(self, reason, detail)

    return type(reason.name, (ProviderError,), {"__init__": __init__, "reason": reason})


PinUnverified = _subclass(ReasonCode.PIN_UNVERIFIED)
ModelNotAllowed = _subclass(ReasonCode.MODEL_NOT_ALLOWED)
OriginNotAllowed = _subclass(ReasonCode.ORIGIN_NOT_ALLOWED)
TlsRequired = _subclass(ReasonCode.TLS_REQUIRED)
RedirectRefused = _subclass(ReasonCode.REDIRECT_REFUSED)
RequestTooLarge = _subclass(ReasonCode.REQUEST_TOO_LARGE)
ResponseTooLarge = _subclass(ReasonCode.RESPONSE_TOO_LARGE)
ProtocolViolation = _subclass(ReasonCode.PROTOCOL_VIOLATION)
AuthBlocked = _subclass(ReasonCode.AUTH_BLOCKED)
QuotaExhausted = _subclass(ReasonCode.QUOTA_EXHAUSTED)
RateLimited = _subclass(ReasonCode.RATE_LIMITED)
TransientUpstream = _subclass(ReasonCode.TRANSIENT_UPSTREAM)
PossiblyBilledTimeout = _subclass(ReasonCode.POSSIBLY_BILLED_TIMEOUT)
UnknownUsage = _subclass(ReasonCode.UNKNOWN_USAGE)
ConfigInvalid = _subclass(ReasonCode.CONFIG_INVALID)
HeaderForbidden = _subclass(ReasonCode.HEADER_FORBIDDEN)
DeadlineExceeded = _subclass(ReasonCode.DEADLINE_EXCEEDED)


class LiveExecutionBlocked(PinUnverified):
    """Raised whenever live execution is attempted with an unverified pin.

    Subclassing :class:`PinUnverified` keeps ``reason`` stable as
    ``PIN_UNVERIFIED`` while giving callers a precise type to catch around
    live-egress entry points (client and broker transport).
    """

    def __init__(self, detail: str = "pin.status:UNVERIFIED") -> None:
        PinUnverified.__init__(self, detail)


class TransportTimeout(PossiblyBilledTimeout):
    """A transport/broker timeout signal.

    Timeouts are billed-ambiguous: the upstream may already have produced and
    charged a response.  This type must never be retried automatically.
    """

    def __init__(self, detail: str = "transport.timeout") -> None:
        PossiblyBilledTimeout.__init__(self, detail)


_DEPENDENCY_ERROR_TYPES: Final = {
    error_type.reason: error_type
    for error_type in (
        LiveExecutionBlocked,
        ModelNotAllowed,
        OriginNotAllowed,
        TlsRequired,
        RedirectRefused,
        RequestTooLarge,
        ResponseTooLarge,
        ProtocolViolation,
        AuthBlocked,
        QuotaExhausted,
        RateLimited,
        TransientUpstream,
        UnknownUsage,
        ConfigInvalid,
        HeaderForbidden,
    )
}


def _translate_dependency_error(
    error: Exception, source: str, *, timeout_type: type[ProviderError]
) -> ProviderError:
    """Use local details and exception types at an injected dependency boundary."""

    reason = getattr(error, "reason", None) if isinstance(error, ProviderError) else None
    if (
        isinstance(error, (TimeoutError, TransportTimeout))
        or reason is ReasonCode.POSSIBLY_BILLED_TIMEOUT
    ):
        return timeout_type(f"{source}.timeout")
    if reason is ReasonCode.DEADLINE_EXCEEDED:
        return DeadlineExceeded(f"{source}.deadline")
    if isinstance(reason, ReasonCode):
        error_type = _DEPENDENCY_ERROR_TYPES.get(reason, ProtocolViolation)
    else:
        error_type = ProtocolViolation
    return error_type(f"{source}.error")


__all__ = [
    "MAX_DETAIL_CHARS",
    "ReasonCode",
    "ProviderError",
    "PinUnverified",
    "LiveExecutionBlocked",
    "ModelNotAllowed",
    "OriginNotAllowed",
    "TlsRequired",
    "RedirectRefused",
    "RequestTooLarge",
    "ResponseTooLarge",
    "ProtocolViolation",
    "AuthBlocked",
    "QuotaExhausted",
    "RateLimited",
    "TransientUpstream",
    "PossiblyBilledTimeout",
    "UnknownUsage",
    "ConfigInvalid",
    "HeaderForbidden",
    "TransportTimeout",
    "DeadlineExceeded",
]
