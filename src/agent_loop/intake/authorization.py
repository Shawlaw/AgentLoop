"""Authorization records, protected-ledger CAS and verified-task gating (A02).

Threat boundary
---------------
Authorization may only come from a maintainer (or a fully provenance-verified
scanner) and is stored in a protected, append-only ledger.  Everything else is
untrusted data.

Two independent things must line up before :func:`-evaluate` can allow work:

1. **What was approved.**  An :class:`AuthorizationRecord` binds repository ID,
   Issue number, task ID, raw body SHA-256, ordered edit IDs, authorizing actor
   ID, policy revision, authorization revision and the allowed path prefixes.
2. **What is being executed.**  :func:`verify_task_from_body` parses the exact
   raw body bytes whose SHA-256 the history fingerprint attests, applies the
   frozen task schema, recomputes the source-specific ``task_id`` and enforces
   the protected upstream allowlist.  The resulting :class:`VerifiedTask` is
   the *only* task form :func:`evaluate` / :func:`authorize` accept, so a task
   mapping that was never derived from the approved Issue cannot be substituted
   in.

Fail-closed rules implemented here:

* no record -> ``AUTHORIZATION_MISSING``;
* missing/malformed ledger-head revision -> ``AUTHORIZATION_STALE`` /
  ``AUTHORIZATION_INVALID`` (a cached approval can never skip the head check);
* revoked record -> ``AUTHORIZATION_REVOKED``;
* stale policy revision / stale authorization revision -> ``AUTHORIZATION_STALE``;
* body digest or edit-ID mismatch -> ``DIGEST_MISMATCH`` (includes "edit the
  body and revert it byte for byte": the body digest matches but the edit IDs
  moved);
* scanner-actor approvals additionally require an Issue-bound
  :class:`~agent_loop.intake.identity.ScannerProvenance`; the actor ID alone is
  never sufficient;
* path outside the approved prefixes, absolute paths, ``..`` traversal and
  case-ambiguous matches -> ``SCOPE_DENIED``;
* a compare-and-swap append/revoke based on a stale revision ->
  :class:`~agent_loop.intake.errors.LedgerConflict`.

Diagnostics never interpolate untrusted path or value text: only fixed codes
reach the error detail.

``MemoryLedger`` is the deterministic local implementation for tests and
offline runs.  Durable/cloud CAS and leases belong to A03; the protocol defined
here is what A03 must preserve.
"""

from __future__ import annotations

import math
import re
import threading
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Final, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from .envelope import parse_issue_body
from .errors import IntakeError, IntakeReason, LedgerConflict
from .fingerprint import HistoryFingerprint
from .identity import (
    ScannerProvenance,
    TrustedConfig,
    validate_task_repository,
    validate_upstream,
)
from .schemas import validate_task
from .strictjson import sha256_hex
from .taskid import (
    MAINTAINER_SOURCE,
    UPSTREAM_SOURCE,
    compute_maintainer_task_id,
    is_task_id,
    verify_upstream_task_id,
)

__all__ = [
    "AuthorizationDecision",
    "AuthorizationLedger",
    "AuthorizationRecord",
    "LedgerKey",
    "MemoryLedger",
    "VerifiedTask",
    "authorization_key",
    "authorize",
    "evaluate",
    "require_scope",
    "scope_covers",
    "scope_denial",
    "validate_requested_path",
    "validate_scope",
    "verify_task_from_body",
]

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_EDIT_ID_RE = re.compile(r"^[!-~]{1,128}$")
_MAX_PATH_LENGTH: Final[int] = 1_024
_MAX_SCOPE_LENGTH: Final[int] = 512

#: Sentinel that makes :class:`VerifiedTask` constructible only through
#: :func:`verify_task_from_body`.
_VERIFIED_TASK_TOKEN: Final[object] = object()


def _is_positive_int(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 1


def _require_positive_int(value: object, detail: str, reason: IntakeReason = IntakeReason.AUTHORIZATION_INVALID) -> int:
    if not _is_positive_int(value):
        raise IntakeError(reason, detail)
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


def validate_requested_path(path: object) -> str:
    """Validate one candidate path before any scope comparison.

    Rejects absolute paths (including Windows drive letters), backslashes,
    empty/``.``/``..`` segments, trailing separators/dots and control characters.
    The diagnostic is a fixed code, never the untrusted path text.
    """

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
    """Validate and authorize candidate paths against the record's scope.

    Every path goes through :func:`validate_requested_path` first, so a path
    that merely *starts* with an approved prefix but contains ``..`` traversal
    is rejected exactly like any other out-of-scope path.
    """

    normalized = tuple(validate_requested_path(path) for path in paths)
    for path in normalized:
        denial = scope_denial(record.scope, path)
        if denial is not None:
            raise IntakeError(IntakeReason.SCOPE_DENIED, denial)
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
# verified task
# ---------------------------------------------------------------------------


def _freeze_value(value: Any) -> Any:
    """Recursively freeze a JSON-ish value so a verified task cannot be edited."""

    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_value(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return value


@dataclass(frozen=True)
class VerifiedTask:
    """A task proven to come from the exact body bytes a fingerprint attests.

    Instances are only constructible through :func:`verify_task_from_body`; the
    private sentinel makes a hand-assembled task (or a substituted mapping)
    unusable at the authorization gate.  The embedded task is recursively
    frozen, so later mutation of the source dictionaries is impossible.
    """

    task: Mapping[str, Any]
    body_sha256: str
    task_id: str
    source: str
    repo_full_name: str
    issue_number: int
    _token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _VERIFIED_TASK_TOKEN:
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "unverified_task")
        if not isinstance(self.task, Mapping):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_type")
        if not isinstance(self.body_sha256, str) or not _DIGEST_RE.match(self.body_sha256):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_digest")
        if not is_task_id(self.task_id):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_id")
        if self.source not in {UPSTREAM_SOURCE, MAINTAINER_SOURCE}:
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_source")
        if not isinstance(self.repo_full_name, str) or not self.repo_full_name:
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_repository")
        if not _is_positive_int(self.issue_number):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_issue")
        if self.task.get("task_id") != self.task_id:
            raise IntakeError(IntakeReason.TASK_ID_MISMATCH, "verified_task_binding")
        if self.task.get("source") != self.source:
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_source_binding")
        if self.task.get("repository") != self.repo_full_name:
            raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "verified_task_repository_binding")
        object.__setattr__(self, "task", _freeze_value(dict(self.task)))


def verify_task_from_body(
    body: bytes | bytearray | memoryview,
    fingerprint: HistoryFingerprint,
    trusted: TrustedConfig,
) -> VerifiedTask:
    """Derive a verified task from the exact approved body bytes.

    Steps (all fail-closed): raw digest must equal ``fingerprint.body_sha256``;
    the frozen envelope parser must find one v1 envelope; the frozen task schema
    must accept the payload; the source-specific ``task_id`` must recompute; the
    target repository must equal the trusted repository; upstream tasks must
    match the protected upstream allowlist.
    """

    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "body_type")
    if not isinstance(fingerprint, HistoryFingerprint):
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "fingerprint_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    raw = bytes(body)
    digest = sha256_hex(raw)
    if digest != fingerprint.body_sha256:
        raise IntakeError(IntakeReason.DIGEST_MISMATCH, "body_digest")
    if fingerprint.repo_id != trusted.repo_id:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "fingerprint_repo_id")

    envelope = parse_issue_body(raw)
    task = dict(envelope.payload)
    validate_task(task)
    source = task.get("source")
    if source == UPSTREAM_SOURCE:
        verify_upstream_task_id(task)
        validate_task_repository(task, trusted)
        validate_upstream(task, trusted)
    elif source == MAINTAINER_SOURCE:
        expected = compute_maintainer_task_id(trusted.repo_id, fingerprint.issue_number)
        if task.get("task_id") != expected:
            raise IntakeError(IntakeReason.TASK_ID_MISMATCH, "maintainer_task_id")
        validate_task_repository(task, trusted)
    else:  # pragma: no cover - frozen schema already restricts ``source``
        raise IntakeError(IntakeReason.SCHEMA_INVALID, "task_source")

    return VerifiedTask(
        task=task,
        body_sha256=digest,
        task_id=task["task_id"],
        source=source,
        repo_full_name=trusted.repo_full_name,
        issue_number=fingerprint.issue_number,
        _token=_VERIFIED_TASK_TOKEN,
    )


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


def _scanner_binding_detail(
    record: AuthorizationRecord,
    verified: VerifiedTask,
    fingerprint: HistoryFingerprint,
    trusted: TrustedConfig,
    provenance: ScannerProvenance,
) -> str | None:
    """Return a fixed mismatch code, or ``None`` when the attestation is bound.

    The attestation itself was produced by the ledger-backed identity gate; here
    it is re-bound to the trusted scanner identity, the approval record, the
    verified task and the authoritative fingerprint so a valid attestation for
    another task/Issue/repository cannot be replayed.
    """

    scanner = trusted.scanner
    if not isinstance(provenance, ScannerProvenance):  # pragma: no cover - typed
        return "provenance_type"
    if provenance.actor_id != scanner.runner_actor_id:
        return "provenance_actor"
    if provenance.app_id != scanner.app_id:
        return "provenance_app"
    if provenance.workflow_id != scanner.workflow_id:
        return "provenance_workflow_id"
    if provenance.workflow_path != scanner.workflow_path:
        return "provenance_workflow_path"
    if provenance.workflow_ref != scanner.workflow_ref:
        return "provenance_workflow_ref"
    if provenance.source_repo_id != scanner.repo_id:
        return "provenance_source_repo"
    if not _is_positive_int(provenance.run_id) or not _is_positive_int(provenance.run_attempt):
        return "provenance_run"
    if provenance.event not in scanner.allowed_events:
        return "provenance_event"
    if verified.source != UPSTREAM_SOURCE:
        # Machine attestations cover scanned upstream tasks, never manual ones.
        return "provenance_task_source"
    if provenance.target_repo_id != trusted.repo_id or record.repo_id != trusted.repo_id:
        return "provenance_repo_id"
    if provenance.target_repository != trusted.repo_full_name:
        return "provenance_repository"
    if provenance.target_issue_number != fingerprint.issue_number:
        return "provenance_issue"
    if record.issue_number != provenance.target_issue_number:
        return "provenance_record_issue"
    if provenance.task_id != record.task_id or record.task_id != verified.task_id:
        return "provenance_task_id"
    if (
        provenance.body_sha256 != record.body_sha256
        or record.body_sha256 != fingerprint.body_sha256
        or verified.body_sha256 != fingerprint.body_sha256
    ):
        return "provenance_body_digest"
    return None


def evaluate(
    record: AuthorizationRecord,
    verified: VerifiedTask,
    fingerprint: HistoryFingerprint,
    now: float,
    *,
    trusted: TrustedConfig,
    ledger_head_revision: int,
    scanner_provenance: ScannerProvenance | None = None,
    paths: Sequence[str] = (),
) -> AuthorizationDecision:
    """Evaluate an approval against a *verified* task and authoritative version.

    ``ledger_head_revision`` is the protected ledger head revision for this
    Issue and is mandatory: an allow decision can never be produced from a
    cached record without proving it is still the head.  ``scanner_provenance``
    is mandatory when the approval actor is the scanner machine actor.
    """

    if not isinstance(record, AuthorizationRecord):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_type")
    if not isinstance(verified, VerifiedTask):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    if not isinstance(fingerprint, HistoryFingerprint):
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "fingerprint_type")
    head_revision = _require_positive_int(
        ledger_head_revision,
        "ledger_head_revision",
        IntakeReason.AUTHORIZATION_STALE,
    )
    check_time = _require_finite(now, "now")

    if record.repo_id != trusted.repo_id:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "record_repo_id")
    if verified.repo_full_name != trusted.repo_full_name:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "verified_task_repository")
    if fingerprint.repo_id != trusted.repo_id:
        return _deny(record, IntakeReason.REPOSITORY_MISMATCH, "fingerprint_repo_id")
    if verified.issue_number != fingerprint.issue_number:
        return _deny(record, IntakeReason.HISTORY_DRIFT, "verified_task_issue")
    if record.issue_number != fingerprint.issue_number:
        return _deny(record, IntakeReason.HISTORY_DRIFT, "issue_number")
    if verified.body_sha256 != fingerprint.body_sha256:
        return _deny(record, IntakeReason.DIGEST_MISMATCH, "task_body_digest")
    if record.task_id != verified.task_id:
        return _deny(record, IntakeReason.TASK_ID_MISMATCH, "record_task_id")

    if record.actor_id in trusted.maintainer_actor_ids:
        pass
    elif record.actor_id == trusted.scanner.runner_actor_id:
        if scanner_provenance is None:
            return _deny(record, IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_required")
        detail = _scanner_binding_detail(record, verified, fingerprint, trusted, scanner_provenance)
        if detail is not None:
            return _deny(record, IntakeReason.SCANNER_PROVENANCE_MISMATCH, detail)
    else:
        return _deny(record, IntakeReason.AUTHOR_NOT_TRUSTED, "record_actor")

    if record.is_revoked:
        return _deny(record, IntakeReason.AUTHORIZATION_REVOKED, "revoked")
    if record.authorization_revision != head_revision:
        # A retained/cached approval is not the current authority.
        return _deny(record, IntakeReason.AUTHORIZATION_STALE, "revision_not_latest")
    if record.policy_revision != trusted.policy_revision:
        return _deny(record, IntakeReason.AUTHORIZATION_STALE, "policy_revision")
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
                normalized = validate_requested_path(path)
            except IntakeError as exc:
                # A malformed candidate path is still a scope rejection, not a
                # crash: evaluation always answers "allow" or a specific reason.
                return _deny(record, IntakeReason.SCOPE_DENIED, exc.detail)
            denial = scope_denial(record.scope, normalized)
            if denial is not None:
                return _deny(record, IntakeReason.SCOPE_DENIED, denial)
    return _allow(record)


def authorize(
    ledger: AuthorizationLedger,
    verified: VerifiedTask,
    fingerprint: HistoryFingerprint,
    now: float,
    *,
    trusted: TrustedConfig,
    scanner_provenance: ScannerProvenance | None = None,
    paths: Sequence[str] = (),
) -> AuthorizationDecision:
    """Fetch the ledger head for this Issue and evaluate the verified task.

    A missing record is ``AUTHORIZATION_MISSING``: absence of an approval is a
    rejection, never an implicit allow.  The head revision comes from the
    protected ledger, not from the caller or the record.
    """

    if not hasattr(ledger, "latest"):
        raise IntakeError(IntakeReason.LEDGER_INVALID, "ledger_type")
    if not isinstance(verified, VerifiedTask):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_type")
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
        verified,
        fingerprint,
        now,
        trusted=trusted,
        ledger_head_revision=latest.authorization_revision,
        scanner_provenance=scanner_provenance,
        paths=paths,
    )
