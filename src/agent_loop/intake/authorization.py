"""Authorization records, protected-ledger CAS and evaluation (A02).

Threat boundary
---------------
Authorization may only come from a maintainer (or a fully provenance-verified
scanner) and is stored in a protected, append-only ledger.  Everything else is
untrusted data.

An :class:`AuthorizationRecord` binds *all* of the following to one approval:
repository ID, Issue number, task ID, raw body SHA-256, ordered edit IDs,
authorizing actor ID, policy revision, authorization revision and the allowed
path prefixes (scope).  Any change to body, version, scope or policy therefore
requires a new approval: the old record either fails evaluation or is
superseded by a CAS append.

Fail-closed rules implemented here:

* no record -> ``AUTHORIZATION_MISSING``;
* revoked record -> ``AUTHORIZATION_REVOKED``;
* stale policy revision / stale authorization revision -> ``AUTHORIZATION_STALE``;
* body digest or edit-ID mismatch -> ``DIGEST_MISMATCH`` (includes "edit the
  body and revert it byte for byte": the body digest matches but the edit IDs
  moved);
* path outside the approved prefixes, absolute paths, ``..`` traversal and
  case-ambiguous matches -> ``SCOPE_DENIED``;
* a compare-and-swap append/revoke based on a stale revision ->
  :class:`~agent_loop.intake.errors.LedgerConflict`.

``MemoryLedger`` is the deterministic local implementation for tests and
offline runs.  Durable/cloud CAS and leases belong to A03; the protocol defined
here is what A03 must preserve.
"""

from __future__ import annotations

import math
import re
import threading
from dataclasses import dataclass, replace
from typing import Any, Final, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from .errors import IntakeError, IntakeReason, LedgerConflict
from .fingerprint import HistoryFingerprint
from .identity import TrustedConfig
from .taskid import UPSTREAM_SOURCE, expected_upstream_task_id, is_task_id

__all__ = [
    "AuthorizationDecision",
    "AuthorizationLedger",
    "AuthorizationRecord",
    "LedgerKey",
    "MemoryLedger",
    "authorization_key",
    "authorize",
    "evaluate",
    "require_scope",
    "scope_covers",
    "scope_denial",
    "validate_scope",
]

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_EDIT_ID_RE = re.compile(r"^[!-~]{1,128}$")
_MAX_PATH_LENGTH: Final[int] = 1_024
_MAX_SCOPE_LENGTH: Final[int] = 512


def _is_positive_int(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 1


def _require_positive_int(value: object, detail: str) -> int:
    if not _is_positive_int(value):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, detail)
    return value  # type: ignore[return-value]


def _require_finite(value: object, detail: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, detail)
    number = float(value)
    if not math.isfinite(number) or number < 0.0:
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, detail)
    return number


# ---------------------------------------------------------------------------
# scope
# ---------------------------------------------------------------------------


def _normalize_scope_entry(entry: object) -> str:
    if not isinstance(entry, str) or not entry or len(entry) > _MAX_SCOPE_LENGTH:
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in entry):
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry_characters")
    if "\\" in entry or entry.startswith("/") or entry.endswith("/"):
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry_absolute")
    if "//" in entry:
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry_segments")
    for segment in entry.split("/"):
        if not segment or segment in {".", ".."}:
            raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry_segments")
        if segment.endswith("."):
            raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_entry_segments")
    return entry


def validate_scope(scope: Iterable[str]) -> tuple[str, ...]:
    """Normalize and validate an approved scope of POSIX-relative prefixes.

    An empty scope is rejected: an approval that authorizes no path cannot
    express intent and would only create a record that always denies.
    """

    entries = tuple(_normalize_scope_entry(entry) for entry in scope)
    if not entries:
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_empty")
    folded: set[str] = set()
    for entry in entries:
        key = entry.casefold()
        if key in folded:
            # Two prefixes differing only by case would make matching
            # filesystem-dependent ("大小写歧义").
            raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_case_duplicate")
        folded.add(key)
    return entries


def _validate_requested_path(path: object) -> str:
    if not isinstance(path, str) or not path or len(path) > _MAX_PATH_LENGTH:
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_shape")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_characters")
    if "\\" in path:
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_separator")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_absolute")
    if path.endswith("/") or "//" in path:
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_segments")
    segments = path.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_traversal")
    if any(segment.endswith(".") for segment in segments):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "path_segments")
    return path


def scope_denial(scope: Sequence[str], path: str) -> str | None:
    """Return a stable denial code, or ``None`` when ``path`` is covered.

    Exact case-sensitive prefix matching only.  A case-insensitive-only match is
    reported as ``case_ambiguity`` instead of being accepted: on a
    case-insensitive filesystem it could resolve outside the approved tree.
    """

    for prefix in scope:
        if path == prefix or path.startswith(prefix + "/"):
            return None
    folded = path.casefold()
    for prefix in scope:
        folded_prefix = prefix.casefold()
        if folded == folded_prefix or folded.startswith(folded_prefix + "/"):
            return "case_ambiguity"
    return "outside_scope"


def scope_covers(scope: Sequence[str], path: str) -> bool:
    """Bool form of :func:`scope_denial` for already validated inputs."""

    return scope_denial(scope, path) is None


def require_scope(record: AuthorizationRecord, paths: Iterable[str]) -> tuple[str, ...]:
    """Raise ``SCOPE_DENIED`` unless every requested path is inside the scope."""

    normalized = tuple(_validate_requested_path(path) for path in paths)
    for path in normalized:
        denial = scope_denial(record.scope, path)
        if denial is not None:
            raise IntakeError(IntakeReason.SCOPE_DENIED, f"{denial}:{path}")
    return normalized


# ---------------------------------------------------------------------------
# record and ledger
# ---------------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class LedgerKey:
    """Protective identity of one Issue's authorization chain."""

    repo_id: int
    issue_number: int

    def __post_init__(self) -> None:
        if not _is_positive_int(self.repo_id):
            raise IntakeError(IntakeReason.LEDGER_INVALID, "key_repo_id")
        if not _is_positive_int(self.issue_number):
            raise IntakeError(IntakeReason.LEDGER_INVALID, "key_issue_number")


@dataclass(frozen=True)
class AuthorizationRecord:
    """Immutable approval bound to one exact Issue version and scope.

    ``issued_at`` / ``revoked_at`` are monotonic-clock seconds provided by the
    caller's injected clock (see :mod:`agent_loop.intake.freshness`); they are
    ordering evidence inside one control process, not wall-clock timestamps.
    """

    repo_id: int
    issue_number: int
    task_id: str
    body_sha256: str
    edit_ids: tuple[str, ...]
    actor_id: int
    policy_revision: int
    authorization_revision: int
    scope: tuple[str, ...]
    issued_at: float
    revoked_at: float | None = None

    def __post_init__(self) -> None:
        _require_positive_int(self.repo_id, "record_repo_id")
        _require_positive_int(self.issue_number, "record_issue_number")
        _require_positive_int(self.actor_id, "record_actor_id")
        _require_positive_int(self.policy_revision, "record_policy_revision")
        _require_positive_int(self.authorization_revision, "record_revision")
        if not is_task_id(self.task_id):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_task_id")
        if not isinstance(self.body_sha256, str) or not _DIGEST_RE.match(self.body_sha256):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_body_digest")
        edit_ids = tuple(self.edit_ids)
        if len(set(edit_ids)) != len(edit_ids):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_edit_id_duplicate")
        for edit_id in edit_ids:
            if not isinstance(edit_id, str) or not _EDIT_ID_RE.match(edit_id):
                raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_edit_id")
        scope = validate_scope(self.scope)
        issued_at = _require_finite(self.issued_at, "record_issued_at")
        revoked_at: float | None = None
        if self.revoked_at is not None:
            revoked_at = _require_finite(self.revoked_at, "record_revoked_at")
            if revoked_at < issued_at:
                raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_revoked_before_issued")
        object.__setattr__(self, "edit_ids", edit_ids)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "revoked_at", revoked_at)

    @property
    def key(self) -> LedgerKey:
        return LedgerKey(repo_id=self.repo_id, issue_number=self.issue_number)

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None


def authorization_key(record: AuthorizationRecord) -> LedgerKey:
    """Return the ledger key of an authorization record."""

    if not isinstance(record, AuthorizationRecord):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_type")
    return record.key


@runtime_checkable
class AuthorizationLedger(Protocol):
    """Append-only, revision-monotonic authorization ledger protocol.

    Implementations must enforce compare-and-swap semantics: a caller that
    appends or revokes based on a revision that is no longer the latest must get
    :class:`LedgerConflict` and must re-read before retrying.
    """

    def latest(self, key: LedgerKey) -> AuthorizationRecord | None: ...

    def append(
        self,
        record: AuthorizationRecord,
        expected_prev_revision: int | None,
    ) -> AuthorizationRecord: ...

    def revoke(self, key: LedgerKey, expected_revision: int, at: float) -> AuthorizationRecord: ...


class MemoryLedger:
    """Deterministic in-memory ledger with CAS semantics (tests/offline only).

    Not durable: all state is lost on construction.  A03 owns durable storage;
    this class exists to make the protocol and its invariants testable without
    cloud or SQLite.
    """

    def __init__(self) -> None:
        self._entries: dict[LedgerKey, tuple[AuthorizationRecord, ...]] = {}
        self._lock = threading.Lock()

    def latest(self, key: LedgerKey) -> AuthorizationRecord | None:
        if not isinstance(key, LedgerKey):
            raise IntakeError(IntakeReason.LEDGER_INVALID, "key_type")
        with self._lock:
            history = self._entries.get(key, ())
            return history[-1] if history else None

    def history(self, key: LedgerKey) -> tuple[AuthorizationRecord, ...]:
        if not isinstance(key, LedgerKey):
            raise IntakeError(IntakeReason.LEDGER_INVALID, "key_type")
        with self._lock:
            return self._entries.get(key, ())

    def append(
        self,
        record: AuthorizationRecord,
        expected_prev_revision: int | None,
    ) -> AuthorizationRecord:
        if not isinstance(record, AuthorizationRecord):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_type")
        key = record.key
        with self._lock:
            history = self._entries.get(key, ())
            if expected_prev_revision is None:
                if history:
                    raise LedgerConflict("unexpected_previous")
                previous_revision = 0
            else:
                if isinstance(expected_prev_revision, bool) or not isinstance(
                    expected_prev_revision, int
                ):
                    raise LedgerConflict("expected_revision_type")
                if not history:
                    raise LedgerConflict("no_previous_record")
                if history[-1].authorization_revision != expected_prev_revision:
                    raise LedgerConflict("stale_previous_revision")
                previous_revision = expected_prev_revision
            if record.authorization_revision != previous_revision + 1:
                raise LedgerConflict("revision_not_incremented")
            if history:
                previous = history[-1]
                if previous.task_id != record.task_id:
                    # A key must not silently switch to a different task.
                    raise LedgerConflict("task_id_changed")
                if (
                    previous.revoked_at is None
                    and record.revoked_at is None
                    and previous.body_sha256 == record.body_sha256
                    and previous.edit_ids == record.edit_ids
                    and previous.policy_revision == record.policy_revision
                    and previous.scope == record.scope
                ):
                    raise LedgerConflict("duplicate_approval")
            self._entries[key] = history + (record,)
            return record

    def revoke(self, key: LedgerKey, expected_revision: int, at: float) -> AuthorizationRecord:
        if not isinstance(key, LedgerKey):
            raise IntakeError(IntakeReason.LEDGER_INVALID, "key_type")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int):
            raise LedgerConflict("expected_revision_type")
        revoked_at = _require_finite(at, "revoke_at")
        with self._lock:
            history = self._entries.get(key, ())
            if not history:
                raise LedgerConflict("no_record")
            latest = history[-1]
            if latest.authorization_revision != expected_revision:
                raise LedgerConflict("stale_revision")
            if latest.revoked_at is not None:
                raise LedgerConflict("already_revoked")
            revoked = replace(
                latest,
                authorization_revision=latest.authorization_revision + 1,
                revoked_at=revoked_at,
            )
            self._entries[key] = history + (revoked,)
            return revoked


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizationDecision:
    """Explicit allow/deny result with a stable reason for denials."""

    ok: bool
    reason: IntakeReason | None
    detail: str
    authorization_revision: int
    record: AuthorizationRecord

    def require_ok(self) -> AuthorizationRecord:
        """Raise ``IntakeError`` for a denial; return the record when allowed."""

        if not self.ok:
            raise IntakeError(self.reason or IntakeReason.AUTHORIZATION_MISSING, self.detail)
        return self.record


def _allow(record: AuthorizationRecord) -> AuthorizationDecision:
    return AuthorizationDecision(
        ok=True,
        reason=None,
        detail="",
        authorization_revision=record.authorization_revision,
        record=record,
    )


def _deny(record: AuthorizationRecord, reason: IntakeReason, detail: str) -> AuthorizationDecision:
    return AuthorizationDecision(
        ok=False,
        reason=reason,
        detail=detail,
        authorization_revision=record.authorization_revision,
        record=record,
    )


def evaluate(
    record: AuthorizationRecord,
    task: Mapping[str, Any],
    fingerprint: HistoryFingerprint,
    now: float,
    *,
    trusted: TrustedConfig,
    paths: Sequence[str] = (),
    latest_revision: int | None = None,
) -> AuthorizationDecision:
    """Evaluate an approval against the current authoritative version.

    ``trusted`` supplies the repo ID, full name and current policy revision;
    ``latest_revision`` lets a caller that may hold a cached record prove it is
    still the ledger head.  ``paths`` are the candidate paths to authorize
    (empty means "binding checks only").
    """

    if not isinstance(record, AuthorizationRecord):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    if not isinstance(fingerprint, HistoryFingerprint):
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "fingerprint_type")
    if not isinstance(task, Mapping):
        raise IntakeError(IntakeReason.SCHEMA_INVALID, "task_type")
    check_time = _require_finite(now, "now")

    if record.repo_id != trusted.repo_id:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "record_repo_id")
    if task.get("repository") != trusted.repo_full_name:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "task_repository")
    if fingerprint.repo_id != trusted.repo_id:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "fingerprint_repo_id")
    if record.issue_number != fingerprint.issue_number:
        return _deny(record, IntakeReason.HISTORY_DRIFT, "issue_number")
    if record.task_id != task.get("task_id"):
        return _deny(record, IntakeReason.TASK_ID_MISMATCH, "record_task_id")
    if task.get("source") == UPSTREAM_SOURCE:
        # The protocol ID must still match the task's own fields: a forged or
        # stale task object cannot be carried by a matching approval ID.
        try:
            recomputed = expected_upstream_task_id(task)
        except IntakeError:
            return _deny(record, IntakeReason.TASK_ID_INVALID, "task_fields")
        if task.get("task_id") != recomputed:
            return _deny(record, IntakeReason.TASK_ID_MISMATCH, "task_fields")
    if (
        record.actor_id not in trusted.maintainer_actor_ids
        and record.actor_id != trusted.scanner.runner_actor_id
    ):
        # An approval by an actor that is no longer trusted (policy/config
        # change) is stale authority, not a valid approval.
        return _deny(record, IntakeReason.AUTHOR_NOT_TRUSTED, "record_actor")
    if record.is_revoked:
        return _deny(record, IntakeReason.AUTHORIZATION_REVOKED, "revoked")
    if record.policy_revision != trusted.policy_revision:
        return _deny(record, IntakeReason.AUTHORIZATION_STALE, "policy_revision")
    if latest_revision is not None and record.authorization_revision != latest_revision:
        return _deny(record, IntakeReason.AUTHORIZATION_STALE, "revision_not_latest")
    if check_time < record.issued_at:
        return _deny(record, IntakeReason.AUTHORIZATION_STALE, "issued_at_in_future")
    if record.body_sha256 != fingerprint.body_sha256:
        return _deny(record, IntakeReason.DIGEST_MISMATCH, "body_digest")
    if tuple(record.edit_ids) != tuple(fingerprint.edit_ids):
        # Same body bytes but a different edit history (edit + revert) must not
        # resurrect an old approval.
        return _deny(record, IntakeReason.DIGEST_MISMATCH, "edit_ids")
    if paths:
        for path in paths:
            try:
                normalized = _validate_requested_path(path)
            except IntakeError as exc:
                # A malformed candidate path is still a scope rejection, not a
                # crash: evaluation always answers "allow" or a specific reason.
                return _deny(record, IntakeReason.SCOPE_DENIED, exc.detail)
            denial = scope_denial(record.scope, normalized)
            if denial is not None:
                return _deny(record, IntakeReason.SCOPE_DENIED, f"{denial}:{normalized}")
    return _allow(record)


def authorize(
    ledger: AuthorizationLedger,
    task: Mapping[str, Any],
    fingerprint: HistoryFingerprint,
    now: float,
    *,
    trusted: TrustedConfig,
    paths: Sequence[str] = (),
) -> AuthorizationDecision:
    """Fetch the ledger head for this Issue and evaluate it.

    A missing record is ``AUTHORIZATION_MISSING``: absence of an approval is a
    rejection, never an implicit allow.
    """

    if not hasattr(ledger, "latest"):
        raise IntakeError(IntakeReason.LEDGER_INVALID, "ledger_type")
    if not isinstance(fingerprint, HistoryFingerprint):
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "fingerprint_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    key = LedgerKey(repo_id=trusted.repo_id, issue_number=fingerprint.issue_number)
    latest = ledger.latest(key)
    if latest is None:
        raise IntakeError(IntakeReason.AUTHORIZATION_MISSING, "no_record")
    return evaluate(
        latest,
        task,
        fingerprint,
        now,
        trusted=trusted,
        paths=paths,
        latest_revision=latest.authorization_revision,
    )
