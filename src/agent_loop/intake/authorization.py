"""Authorization records, protected-ledger CAS and the verified execution gate.

Threat boundary
---------------
Authorization may only come from a maintainer (or a fully provenance-verified
scanner) and is stored in a protected, append-only ledger.  Everything else is
untrusted data.

The single public allow path is :func:`authorize`.  It performs all of the
following internally; none of them can be skipped or supplied by the caller:

1. **What is approved.**  An :class:`AuthorizationRecord` binds repository ID,
   Issue number, task ID, raw body SHA-256, ordered edit IDs, authorizing actor
   ID, policy revision, authorization revision and the allowed path prefixes.
2. **What will execute.**  :func:`verify_task_from_body` parses the exact raw
   body bytes whose SHA-256 the fingerprint attests, applies the frozen task
   schema, recomputes the source-specific ``task_id``, enforces the protected
   upstream allowlist and records a fingerprint of every protected trust anchor
   (repository, policy revision, allowlist, maintainer set, scanner identity).
   The resulting :class:`VerifiedTask` is an opaque capability: it cannot be
   constructed, copied, deep-copied, pickled or ``dataclasses.replace``-d, and
   its content is covered by a process-private HMAC.  ``authorize`` re-checks
   the HMAC *and* that the current protected anchors still match the recorded
   fingerprint, so a task verified before a policy/allowlist change is stale.
3. **Who is allowed.**  The authoritative Issue metadata is part of the call:
   the Issue author must be a trusted maintainer or the trusted scanner machine
   actor, the Issue state must be open, and the author kind must agree with the
   approval kind (a trusted approver on an untrusted Issue, a scanner approval
   on a maintainer Issue and a maintainer approval on a scanner Issue are all
   rejected).
4. **Is the approval current.**  The ledger head is read *inside* this function
   from the protected ledger; a cached record never supplies its own revision
   evidence.  A revoked, superseded, stale-policy or out-of-scope record is
   rejected.

``MemoryLedger`` is the deterministic local implementation for tests and offline
runs.  Durable/cloud CAS and leases belong to A03; the protocol defined here is
what A03 must preserve.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from .envelope import parse_issue_body
from .errors import IntakeError, IntakeReason, LedgerConflict
from .fingerprint import HistoryFingerprint
from .identity import (
    AuthorKind,
    IssueMetadata,
    ScannerProvenance,
    TrustedConfig,
    _snapshot_issue_metadata,
    require_scanner_provenance_fields,
    trusted_config_fingerprint,
    validate_issue_author,
    validate_task_repository,
    validate_upstream,
)
from .schemas import validate_task
from .strictjson import canonical_json_bytes, sha256_hex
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
    "require_scope",
    "scope_covers",
    "scope_denial",
    "validate_requested_path",
    "validate_scope",
    "verify_task_from_body",
]

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_EDIT_ID_RE = re.compile(r"^[!-~]{1,128}$")
_MAX_PATH_LENGTH: Final[int] = 1_024
_MAX_SCOPE_LENGTH: Final[int] = 512

#: Process-private key for capability attestations.  Not exported; the HMAC
#: binds every issued capability to its exact field values.
_CAPABILITY_KEY: Final[bytes] = secrets.token_bytes(32)


def _is_positive_int(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 1


def _require_positive_int(
    value: object,
    detail: str,
    reason: IntakeReason = IntakeReason.AUTHORIZATION_INVALID,
) -> int:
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


def _thaw(value: Any) -> Any:
    """Recursively convert frozen containers back to JSON-serializable ones."""

    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    return value


def _deep_freeze(value: Any) -> Any:
    """Recursively freeze a JSON-ish value so a verified task cannot be edited."""

    if isinstance(value, Mapping):
        return MappingProxyType({key: _deep_freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(item) for item in value)
    return value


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


def validate_scope(scope: object) -> tuple[str, ...]:
    """Normalize and validate an approved scope of POSIX-relative prefixes.

    A scalar string/bytes (or a mapping) is rejected: iterating it would silently
    turn a malformed grant into one-character prefixes.  An empty scope is also
    rejected: an approval that authorizes no path cannot express intent.
    """

    if isinstance(scope, (str, bytes, bytearray)) or isinstance(scope, Mapping):
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_scalar")
    if not isinstance(scope, Iterable):
        raise IntakeError(IntakeReason.SCOPE_INVALID, "scope_type")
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


def _normalize_path_collection(paths: object) -> tuple[str, ...]:
    """Validate the candidate-path collection itself.

    ``None``, strings/bytes and mappings are malformed (not "no candidate
    paths"); the explicit empty list/tuple keeps its meaning.  Other iterables
    (generators, sets) are rejected as ambiguous.
    """

    if paths is None or isinstance(paths, (str, bytes, bytearray)) or isinstance(paths, Mapping):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "paths_collection")
    if not isinstance(paths, (list, tuple)):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "paths_collection")
    return tuple(paths)


def require_scope(record: AuthorizationRecord, paths: Iterable[str]) -> tuple[str, ...]:
    """Validate and authorize candidate paths against the record's scope.

    Every path goes through :func:`validate_requested_path` first, so a path
    that merely *starts* with an approved prefix but contains ``..`` traversal
    is rejected exactly like any other out-of-scope path.
    """

    normalized = tuple(
        validate_requested_path(path) for path in _normalize_path_collection(paths)
    )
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
        raw_edit_ids = self.edit_ids
        if not isinstance(raw_edit_ids, (list, tuple)) or any(
            type(edit_id) is not str for edit_id in raw_edit_ids
        ):
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_edit_id")
        edit_ids = tuple(raw_edit_ids)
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
            revoked = AuthorizationRecord(
                repo_id=latest.repo_id,
                issue_number=latest.issue_number,
                task_id=latest.task_id,
                body_sha256=latest.body_sha256,
                edit_ids=latest.edit_ids,
                actor_id=latest.actor_id,
                policy_revision=latest.policy_revision,
                authorization_revision=latest.authorization_revision + 1,
                scope=latest.scope,
                issued_at=latest.issued_at,
                revoked_at=revoked_at,
            )
            self._entries[key] = history + (revoked,)
            return revoked


# ---------------------------------------------------------------------------
# verified task capability
# ---------------------------------------------------------------------------

_VERIFIED_TASK_FIELDS: Final[tuple[str, ...]] = (
    "task",
    "body_sha256",
    "task_id",
    "source",
    "repo_full_name",
    "issue_number",
    "policy_fingerprint",
)


def _verified_task_payload(fields: Mapping[str, Any]) -> bytes:
    return canonical_json_bytes(
        {
            "task": _thaw(fields["task"]),
            "body_sha256": fields["body_sha256"],
            "task_id": fields["task_id"],
            "source": fields["source"],
            "repo_full_name": fields["repo_full_name"],
            "issue_number": fields["issue_number"],
            "policy_fingerprint": fields["policy_fingerprint"],
        }
    )


def _verified_task_signature(fields: Mapping[str, Any]) -> str:
    return hmac.new(
        _CAPABILITY_KEY, _verified_task_payload(fields), hashlib.sha256
    ).hexdigest()


class VerifiedTask:
    """Opaque capability: a task proven to come from the approved body bytes.

    Instances are minted only by :func:`verify_task_from_body`.  Direct
    construction, ``copy``/``deepcopy``, pickling and ``dataclasses.replace``
    are all rejected, the embedded task is recursively frozen, and every field
    (including the policy fingerprint captured at verification time) is covered
    by a process-private HMAC.  ``authorize`` re-verifies that HMAC and the
    current protected anchors, so neither payload replacement nor an
    allowlist/policy change between verification and authorization can pass.
    """

    __slots__ = ("_fields", "_signature")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("VerifiedTask is issued only by verify_task_from_body")

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("VerifiedTask is immutable")

    def __delattr__(self, name: str) -> None:
        raise TypeError("VerifiedTask is immutable")

    def __copy__(self) -> "VerifiedTask":
        raise TypeError("VerifiedTask cannot be copied")

    def __deepcopy__(self, memo: Any) -> "VerifiedTask":
        raise TypeError("VerifiedTask cannot be deep-copied")

    def __reduce__(self) -> Any:
        raise TypeError("VerifiedTask cannot be pickled")

    def __getattr__(self, name: str) -> Any:
        fields = object.__getattribute__(self, "_fields")
        try:
            return fields[name]
        except KeyError:
            raise AttributeError(name) from None

    def __repr__(self) -> str:
        return "VerifiedTask(<issued>)"

    def as_mapping(self) -> Mapping[str, Any]:
        return MappingProxyType(dict(self._fields))

    def _signature_ok(self) -> bool:
        return hmac.compare_digest(self._signature, _verified_task_signature(self._fields))

    @classmethod
    def _issue(cls, fields: Mapping[str, Any]) -> "VerifiedTask":
        ordered = {
            "task": _deep_freeze(dict(fields["task"])),
            "body_sha256": fields["body_sha256"],
            "task_id": fields["task_id"],
            "source": fields["source"],
            "repo_full_name": fields["repo_full_name"],
            "issue_number": fields["issue_number"],
            "policy_fingerprint": fields["policy_fingerprint"],
        }
        instance = object.__new__(cls)
        object.__setattr__(instance, "_fields", MappingProxyType(ordered))
        object.__setattr__(instance, "_signature", _verified_task_signature(ordered))
        return instance


def _require_verified_task(verified: object) -> dict[str, Any]:
    """Return the attested fields, or raise for forged/copied/tampered values.

    Only the exact issued type is accepted: a subclass could override field
    access, ``as_mapping`` or the signature check, so all reads go through
    ``object.__getattribute__`` on the private slots.  Uninitialised or malformed
    instances map to a fixed ``verified_task_uninitialised`` reason.
    """

    if type(verified) is not VerifiedTask:  # noqa: E721 - exact type required
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_type")
    try:
        fields = object.__getattribute__(verified, "_fields")
        signature = object.__getattribute__(verified, "_signature")
    except (AttributeError, KeyError):
        raise IntakeError(
            IntakeReason.AUTHORIZATION_INVALID, "verified_task_uninitialised"
        ) from None
    except TypeError:
        raise IntakeError(
            IntakeReason.AUTHORIZATION_INVALID, "verified_task_corrupt"
        ) from None
    if not isinstance(fields, Mapping) or not isinstance(signature, str):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_corrupt")
    if not _SIGNATURE_RE.fullmatch(signature):
        # A malformed signature is rejected before compare_digest (which raises
        # on non-ASCII input) with a fixed diagnostic.
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_corrupt")
    try:
        expected = _verified_task_signature(fields)
        matched = hmac.compare_digest(signature, expected)
    except (IntakeError, KeyError, TypeError, UnicodeError, ValueError):
        raise IntakeError(
            IntakeReason.AUTHORIZATION_INVALID, "verified_task_corrupt"
        ) from None
    if not matched:
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "verified_task_signature")
    return dict(fields)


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
    match the protected upstream allowlist.  The current protected anchors are
    recorded as a policy fingerprint inside the issued capability.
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

    return VerifiedTask._issue(
        {
            "task": task,
            "body_sha256": digest,
            "task_id": task["task_id"],
            "source": source,
            "repo_full_name": trusted.repo_full_name,
            "issue_number": fingerprint.issue_number,
            "policy_fingerprint": trusted_config_fingerprint(trusted),
        }
    )


# ---------------------------------------------------------------------------
# authorization gate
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


_RECORD_FIELDS: Final[tuple[str, ...]] = (
    "repo_id",
    "issue_number",
    "task_id",
    "body_sha256",
    "edit_ids",
    "actor_id",
    "policy_revision",
    "authorization_revision",
    "scope",
    "issued_at",
    "revoked_at",
)


def _validated_record(head: object) -> AuthorizationRecord:
    """Return a validated copy of the exact-type ledger head.

    An exact-type but uninitialised or field-corrupted record (for example one
    built with ``object.__new__``) raises ``AttributeError`` on field access;
    that is a malformed head, not an internal error, and maps to a fixed
    diagnostic.  The returned copy re-runs all record validators, so subsequent
    decisions only ever use validated values.
    """

    if type(head) is not AuthorizationRecord:  # noqa: E721 - exact type required
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid")
    try:
        values = {name: object.__getattribute__(head, name) for name in _RECORD_FIELDS}
    except (AttributeError, TypeError, KeyError):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid") from None
    # Validate the *raw* collection shapes before any conversion: a mapping or
    # scalar must never become a tuple of prefixes/edit ids.
    raw_edit_ids = values["edit_ids"]
    raw_scope = values["scope"]
    if not isinstance(raw_edit_ids, (list, tuple)) or any(
        type(edit_id) is not str for edit_id in raw_edit_ids
    ):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid")
    if not isinstance(raw_scope, (list, tuple)) or any(
        type(prefix) is not str for prefix in raw_scope
    ):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid")
    for name in (
        "repo_id",
        "issue_number",
        "actor_id",
        "policy_revision",
        "authorization_revision",
    ):
        value = values[name]
        if type(value) is not int or value < 1:
            raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid")
    if type(values["task_id"]) is not str or type(values["body_sha256"]) is not str:
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid")
    try:
        return AuthorizationRecord(
            repo_id=values["repo_id"],
            issue_number=values["issue_number"],
            task_id=values["task_id"],
            body_sha256=values["body_sha256"],
            edit_ids=tuple(raw_edit_ids),
            actor_id=values["actor_id"],
            policy_revision=values["policy_revision"],
            authorization_revision=values["authorization_revision"],
            scope=tuple(raw_scope),
            issued_at=values["issued_at"],
            revoked_at=values["revoked_at"],
        )
    except (IntakeError, KeyError, OverflowError, TypeError, ValueError):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_record_invalid") from None


def _allow(record: AuthorizationRecord) -> AuthorizationDecision:
    return AuthorizationDecision(
        ok=True,
        reason=None,
        detail="",
        authorization_revision=record.authorization_revision,
        record=record,
    )


def _deny(
    record: AuthorizationRecord, reason: IntakeReason, detail: str
) -> AuthorizationDecision:
    return AuthorizationDecision(
        ok=False,
        reason=reason,
        detail=detail,
        authorization_revision=record.authorization_revision,
        record=record,
    )


def _scanner_binding_detail(
    record: AuthorizationRecord,
    verified_fields: Mapping[str, Any],
    fingerprint: HistoryFingerprint,
    trusted: TrustedConfig,
    provenance: object,
) -> str | None:
    """Return a fixed mismatch code, or ``None`` when the attestation is bound.

    The attestation itself was minted by the ledger-backed identity gate; here
    its signature is verified and it is re-bound to the trusted scanner
    identity, the approval record, the verified task and the authoritative
    fingerprint so a valid attestation for another task/Issue/repository cannot
    be replayed.
    """

    scanner = trusted.scanner
    provenance_fields = require_scanner_provenance_fields(provenance)
    if provenance_fields["policy_fingerprint"] != trusted_config_fingerprint(trusted):
        # The attestation was minted under a different protected configuration
        # (policy revision / allowlist / maintainer set / scanner identity).
        return "provenance_policy"
    if provenance_fields["actor_id"] != scanner.runner_actor_id:
        return "provenance_actor"
    if provenance_fields["app_id"] != scanner.app_id:
        return "provenance_app"
    if provenance_fields["workflow_id"] != scanner.workflow_id:
        return "provenance_workflow_id"
    if provenance_fields["workflow_path"] != scanner.workflow_path:
        return "provenance_workflow_path"
    if provenance_fields["workflow_ref"] != scanner.workflow_ref:
        return "provenance_workflow_ref"
    if provenance_fields["source_repo_id"] != scanner.repo_id:
        return "provenance_source_repo"
    if not _is_positive_int(provenance_fields["run_id"]) or not _is_positive_int(
        provenance_fields["run_attempt"]
    ):
        return "provenance_run"
    if provenance_fields["event"] not in scanner.allowed_events:
        return "provenance_event"
    if verified_fields["source"] != UPSTREAM_SOURCE:
        # Machine attestations cover scanned upstream tasks, never manual ones.
        return "provenance_task_source"
    if provenance_fields["target_repo_id"] != trusted.repo_id or record.repo_id != trusted.repo_id:
        return "provenance_repo_id"
    if provenance_fields["target_repository"] != trusted.repo_full_name:
        return "provenance_repository"
    if provenance_fields["target_issue_number"] != fingerprint.issue_number:
        return "provenance_issue"
    if record.issue_number != provenance_fields["target_issue_number"]:
        return "provenance_record_issue"
    if (
        provenance_fields["task_id"] != record.task_id
        or record.task_id != verified_fields["task_id"]
    ):
        return "provenance_task_id"
    if (
        provenance_fields["body_sha256"] != record.body_sha256
        or record.body_sha256 != fingerprint.body_sha256
        or verified_fields["body_sha256"] != fingerprint.body_sha256
    ):
        return "provenance_body_digest"
    return None


def _author_kind(record: AuthorizationRecord, trusted: TrustedConfig) -> AuthorKind | None:
    if record.actor_id in trusted.maintainer_actor_ids:
        return AuthorKind.MAINTAINER
    if record.actor_id == trusted.scanner.runner_actor_id:
        return AuthorKind.SCANNER
    return None


def authorize(
    ledger: AuthorizationLedger,
    *,
    verified: VerifiedTask,
    fingerprint: HistoryFingerprint,
    issue_meta: IssueMetadata,
    trusted: TrustedConfig,
    now: float,
    scanner_provenance: ScannerProvenance | None = None,
    paths: Sequence[str] = (),
) -> AuthorizationDecision:
    """Authorize execution: the only public entry that can return an allow.

    Reads the protected ledger head internally, enforces the authoritative Issue
    author/state gate (and that the author kind matches the approval kind),
    re-checks the verified task against the *current* protected anchors, then
    evaluates version, revocation, policy, revision and scope.  A missing
    record raises ``AUTHORIZATION_MISSING``; malformed capabilities raise.
    """

    verified_fields = _require_verified_task(verified)
    if not isinstance(fingerprint, HistoryFingerprint):
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "fingerprint_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    issue_meta = _snapshot_issue_metadata(issue_meta)
    check_time = _require_finite(now, "now")
    candidate_paths = _normalize_path_collection(paths)

    key = LedgerKey(repo_id=trusted.repo_id, issue_number=fingerprint.issue_number)
    try:
        latest = getattr(ledger, "latest", None)
        if not callable(latest):
            raise TypeError
        head = latest(key)
    except IntakeError:
        # A backend detail is never forwarded: callers get a fixed diagnostic.
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_lookup_failed") from None
    except Exception:
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "ledger_lookup_failed") from None
    if head is None:
        raise IntakeError(IntakeReason.AUTHORIZATION_MISSING, "no_record")
    head = _validated_record(head)

    # --- authoritative Issue identity / author / state -------------------
    if issue_meta.repo_id != trusted.repo_id:
        return _deny(head, IntakeReason.REPOSITORY_MISMATCH, "issue_repo_id")
    if issue_meta.repo_full_name != trusted.repo_full_name:
        return _deny(head, IntakeReason.REPOSITORY_MISMATCH, "issue_repo_name")
    if issue_meta.issue_number != fingerprint.issue_number:
        return _deny(head, IntakeReason.HISTORY_DRIFT, "issue_number")
    if issue_meta.node_id != fingerprint.node_id:
        # The author/state metadata must describe the same node whose history
        # was fingerprinted; a snapshot for another node is not authority.
        return _deny(head, IntakeReason.HISTORY_DRIFT, "issue_node")
    if verified_fields["issue_number"] != fingerprint.issue_number:
        return _deny(head, IntakeReason.HISTORY_DRIFT, "verified_task_issue")
    if issue_meta.state != "open":
        return _deny(head, IntakeReason.ISSUE_NOT_OPEN, "issue_state")
    try:
        issue_author = validate_issue_author(issue_meta, trusted)
    except IntakeError as exc:
        return _deny(head, exc.reason, exc.detail)

    # --- current protected anchors vs. verification-time anchors ---------
    if verified_fields["policy_fingerprint"] != trusted_config_fingerprint(trusted):
        # The allowlist/policy/scanner anchors changed after verification.
        return _deny(head, IntakeReason.AUTHORIZATION_STALE, "policy_changed")
    if verified_fields["repo_full_name"] != trusted.repo_full_name:
        return _deny(head, IntakeReason.REPOSITORY_MISMATCH, "verified_task_repository")
    if fingerprint.repo_id != trusted.repo_id:
        return _deny(head, IntakeReason.REPOSITORY_MISMATCH, "fingerprint_repo_id")
    try:
        validate_task_repository(verified_fields["task"], trusted)
        if verified_fields["source"] == UPSTREAM_SOURCE:
            verify_upstream_task_id(verified_fields["task"])
            validate_upstream(verified_fields["task"], trusted)
        elif verified_fields["source"] == MAINTAINER_SOURCE:
            expected_task_id = compute_maintainer_task_id(
                trusted.repo_id, fingerprint.issue_number
            )
            if verified_fields["task_id"] != expected_task_id:
                return _deny(head, IntakeReason.TASK_ID_MISMATCH, "maintainer_task_id")
        else:  # pragma: no cover - factory already restricts source
            return _deny(head, IntakeReason.SCHEMA_INVALID, "task_source")
    except IntakeError as exc:
        return _deny(head, exc.reason, exc.detail)

    if verified_fields["body_sha256"] != fingerprint.body_sha256:
        return _deny(head, IntakeReason.DIGEST_MISMATCH, "task_body_digest")
    if head.task_id != verified_fields["task_id"]:
        return _deny(head, IntakeReason.TASK_ID_MISMATCH, "record_task_id")

    # --- approval kind must be trusted and match the Issue author kind ----
    approval_kind = _author_kind(head, trusted)
    if approval_kind is None:
        return _deny(head, IntakeReason.AUTHOR_NOT_TRUSTED, "record_actor")
    if approval_kind is not issue_author.kind:
        return _deny(head, IntakeReason.AUTHOR_NOT_TRUSTED, "author_kind_mismatch")
    if approval_kind is AuthorKind.SCANNER:
        if scanner_provenance is None:
            return _deny(head, IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_required")
        try:
            detail = _scanner_binding_detail(
                head, verified_fields, fingerprint, trusted, scanner_provenance
            )
        except IntakeError as exc:
            return _deny(head, IntakeReason.SCANNER_PROVENANCE_MISMATCH, exc.detail)
        if detail is not None:
            return _deny(head, IntakeReason.SCANNER_PROVENANCE_MISMATCH, detail)

    # --- record currency and version binding -----------------------------
    if head.repo_id != trusted.repo_id:
        return _deny(head, IntakeReason.REPOSITORY_MISMATCH, "record_repo_id")
    if head.issue_number != fingerprint.issue_number:
        return _deny(head, IntakeReason.HISTORY_DRIFT, "record_issue_number")
    if head.is_revoked:
        return _deny(head, IntakeReason.AUTHORIZATION_REVOKED, "revoked")
    if head.policy_revision != trusted.policy_revision:
        return _deny(head, IntakeReason.AUTHORIZATION_STALE, "policy_revision")
    if check_time < head.issued_at:
        return _deny(head, IntakeReason.AUTHORIZATION_STALE, "issued_at_in_future")
    if head.body_sha256 != fingerprint.body_sha256:
        return _deny(head, IntakeReason.DIGEST_MISMATCH, "body_digest")
    if tuple(head.edit_ids) != tuple(fingerprint.edit_ids):
        # Same body bytes but a different edit history (edit + revert) must not
        # resurrect an old approval.
        return _deny(head, IntakeReason.DIGEST_MISMATCH, "edit_ids")
    for path in candidate_paths:
        try:
            normalized = validate_requested_path(path)
        except IntakeError as exc:
            return _deny(head, IntakeReason.SCOPE_DENIED, exc.detail)
        denial = scope_denial(head.scope, normalized)
        if denial is not None:
            return _deny(head, IntakeReason.SCOPE_DENIED, denial)
    return _allow(head)
