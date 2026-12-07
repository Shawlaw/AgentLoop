"""Stable failure taxonomy for trusted Issue intake (A02).

Threat boundary
---------------
Everything that reaches this module is untrusted input: Issue bodies, GraphQL
payloads, scan-run metadata, ledger snapshots, paths and timestamps.  Control
plane decisions (authorization, policy revision, scope, trust anchors) come
from :mod:`agent_loop.intake.identity` / :mod:`agent_loop.intake.authorization`
and are never derived from those inputs.

Therefore every rejection carries a *stable* machine-readable reason code.  No
code path in this package may fall back to a default, swallow an exception or
invent a decision when parsing or verification is ambiguous.  Callers are
expected to map :class:`IntakeError` to ``BLOCKED`` for the affected round,
record :attr:`IntakeError.reason_code` and surface only sanitized detail.

Detail strings must never contain raw Issue text, tokens, logins or file
contents.  Callers pass short stable identifiers; :func:`sanitize_detail` is a
defence-in-depth filter that keeps those identifiers single-line and bounded
so they cannot forge log lines if a caller ever passes untrusted text.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Final

__all__ = [
    "IntakeError",
    "IntakeReason",
    "LedgerConflict",
    "sanitize_detail",
    "DETAIL_LIMIT",
]

#: Maximum number of characters preserved in ``IntakeError.detail``.
DETAIL_LIMIT: Final[int] = 160

# Control characters (C0/C1), BOM, zero-width and bidi override characters are
# removed before detail reaches a log sink.  They are the classic vector for
# forging log lines or hiding content inside a "sanitized" string.
_FORBIDDEN_CHARS = re.compile(
    "[\x00-\x1f\x7f-\x9f\ufeff\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069]"
)
_WHITESPACE_RUN = re.compile(r"\s+")


class IntakeReason(str, Enum):
    """Stable reason codes for every intake rejection.

    The values are part of the local control-plane contract: tests, evidence
    files and operator runbooks reference them verbatim.  Add new members for
    new failure modes; never rename or reuse an existing value.
    """

    # --- body / envelope -------------------------------------------------
    BODY_NOT_UTF8 = "BODY_NOT_UTF8"
    BODY_TOO_LARGE = "BODY_TOO_LARGE"
    BODY_BOM = "BODY_BOM"
    ENVELOPE_MISSING = "ENVELOPE_MISSING"
    ENVELOPE_DUPLICATE = "ENVELOPE_DUPLICATE"
    ENVELOPE_ORDER = "ENVELOPE_ORDER"
    ENVELOPE_INVALID = "ENVELOPE_INVALID"
    FENCE_INVALID = "FENCE_INVALID"

    # --- strict JSON -----------------------------------------------------
    JSON_INVALID = "JSON_INVALID"
    JSON_DUPLICATE_KEY = "JSON_DUPLICATE_KEY"
    JSON_NONSTANDARD_NUMBER = "JSON_NONSTANDARD_NUMBER"
    JSON_INTEGER_TOO_LARGE = "JSON_INTEGER_TOO_LARGE"
    JSON_TOO_DEEP = "JSON_TOO_DEEP"
    JSON_TOO_LARGE = "JSON_TOO_LARGE"
    JSON_SURROGATE = "JSON_SURROGATE"

    # --- frozen schema ---------------------------------------------------
    SCHEMA_UNKNOWN_VERSION = "SCHEMA_UNKNOWN_VERSION"
    SCHEMA_INVALID = "SCHEMA_INVALID"
    SCHEMA_UNAVAILABLE = "SCHEMA_UNAVAILABLE"

    # --- task identity ---------------------------------------------------
    REPOSITORY_MISMATCH = "REPOSITORY_MISMATCH"
    TASK_ID_MISMATCH = "TASK_ID_MISMATCH"
    TASK_ID_INVALID = "TASK_ID_INVALID"
    REF_INVALID = "REF_INVALID"
    UPSTREAM_NOT_ALLOWED = "UPSTREAM_NOT_ALLOWED"

    # --- actors and provenance -------------------------------------------
    AUTHOR_NOT_TRUSTED = "AUTHOR_NOT_TRUSTED"
    ISSUE_METADATA_INVALID = "ISSUE_METADATA_INVALID"
    SCANNER_PROVENANCE_MISMATCH = "SCANNER_PROVENANCE_MISMATCH"
    CONFIG_INVALID = "CONFIG_INVALID"

    # --- authorization ---------------------------------------------------
    AUTHORIZATION_MISSING = "AUTHORIZATION_MISSING"
    AUTHORIZATION_INVALID = "AUTHORIZATION_INVALID"
    AUTHORIZATION_REVOKED = "AUTHORIZATION_REVOKED"
    AUTHORIZATION_STALE = "AUTHORIZATION_STALE"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"
    SCOPE_DENIED = "SCOPE_DENIED"
    SCOPE_INVALID = "SCOPE_INVALID"
    LEDGER_CONFLICT = "LEDGER_CONFLICT"
    LEDGER_INVALID = "LEDGER_INVALID"

    # --- edit history ----------------------------------------------------
    EDIT_HISTORY_UNAVAILABLE = "EDIT_HISTORY_UNAVAILABLE"
    EDIT_HISTORY_FORBIDDEN = "EDIT_HISTORY_FORBIDDEN"
    EDIT_HISTORY_INCONSISTENT = "EDIT_HISTORY_INCONSISTENT"
    HISTORY_DRIFT = "HISTORY_DRIFT"

    # --- active-authorization freshness ----------------------------------
    FRESHNESS_EXPIRED = "FRESHNESS_EXPIRED"
    FRESHNESS_UNVERIFIED = "FRESHNESS_UNVERIFIED"
    FRESHNESS_ROUND_INVALID = "FRESHNESS_ROUND_INVALID"
    CAPABILITY_REVOKED = "CAPABILITY_REVOKED"
    CAPABILITY_INVALID = "CAPABILITY_INVALID"

    # --- manual task normalization ---------------------------------------
    FIELD_INVALID = "FIELD_INVALID"
    DUPLICATE_ITEM = "DUPLICATE_ITEM"
    ISSUE_NOT_OPEN = "ISSUE_NOT_OPEN"


def sanitize_detail(value: object, *, limit: int = DETAIL_LIMIT) -> str:
    """Return a bounded, single-line, ASCII-only rendering of ``value``.

    This is a *defence in depth* helper, not a licence to pass untrusted text.
    Non-ASCII characters are replaced with ``?`` so that homoglyphs and bidi
    tricks cannot survive into a log line, every control character is dropped
    and the result is truncated to ``limit`` characters.
    """

    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = _FORBIDDEN_CHARS.sub("", text)
    text = "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in text)
    text = _WHITESPACE_RUN.sub(" ", text).strip()
    return text[:limit]


class IntakeError(Exception):
    """Fail-closed intake rejection with a stable reason code.

    ``detail_sanitized`` is sanitized on construction; the original value is
    never retained, so a later ``str(error)`` cannot leak it.
    """

    reason: IntakeReason
    detail: str

    def __init__(self, reason: IntakeReason, detail_sanitized: object = "") -> None:
        if not isinstance(reason, IntakeReason):
            raise TypeError("reason must be an IntakeReason member")
        self.reason = reason
        self.detail = sanitize_detail(detail_sanitized)
        message = reason.value if not self.detail else f"{reason.value}: {self.detail}"
        super().__init__(message)

    @property
    def reason_code(self) -> str:
        """The stable string value of :attr:`reason`."""

        return self.reason.value

    def as_dict(self) -> dict[str, str]:
        """JSON-safe representation for audit records and evidence files."""

        return {"reason": self.reason.value, "detail": self.detail}

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"IntakeError({self.reason.value!r}, {self.detail!r})"


class LedgerConflict(IntakeError):
    """Compare-and-swap failure on the protected authorization ledger.

    Raised by ledger implementations when an append/revoke is based on a stale
    revision.  It is an :class:`IntakeError` so uniform callers can map it to
    ``BLOCKED`` while the revocation path can distinguish the race explicitly.
    """

    def __init__(self, detail_sanitized: object = "") -> None:
        super().__init__(IntakeReason.LEDGER_CONFLICT, detail_sanitized)
