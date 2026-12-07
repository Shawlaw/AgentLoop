"""Authoritative Issue history fingerprints from a double full read (A02, R3).

Threat boundary
---------------
The body digest alone is not a version: a maintainer can edit the body, revert
it to the exact previous bytes, and the SHA-256 would be identical again.  The
authoritative version is therefore the pair *(raw body SHA-256, ordered list of
``userContentEdits`` IDs)* read twice from the same GraphQL ``Issue`` node.

Every fact used here comes from the API read (untrusted transport, but the
authoritative source) and is checked for internal consistency before it is
allowed to become a fingerprint:

* both complete, paginated reads must agree exactly;
* each page boundary must carry the same node identity (typed integer
  repository/Issue IDs), creation time, body digest, edit time and connection
  counts as the read itself, and the cursor chain must reach the last page,
  advance and never repeat/stall;
* continuation pages must contain edits (an empty continuation page proves
  nothing about progress), and an empty history has exactly one page;
* edit IDs must be unique and the count must equal ``totalCount``;
* ``lastEditedAt`` must align with the last edit, ``includesCreatedEdit`` and
  the created edit must align with ``createdAt``;
* deleted/hidden edits, truncated or missing pages, permission errors and
  drifting reads are rejections, never a downgrade to "trust the body";
* previously recorded history (from the authorization ledger) must be an
  ordered prefix of the new read; a rewritten prefix is ``HISTORY_DRIFT``.

The first observation is *frozen* (mutable collections copied to tuples) and its
comparison key is captured **before** the second read, so a reader that recycles
a mutable buffer cannot make two observations compare equal, and the data used
to build the fingerprint cannot be changed afterwards.

Reader failures are classified conservatively and reported with fixed
diagnostics only:

* ``EDIT_HISTORY_UNAVAILABLE`` -- explicitly transient (timeout / connection
  loss / rate limit); a bounded retry is allowed and the freshness pipeline may
  keep the previous window unrenewed;
* ``EDIT_HISTORY_FORBIDDEN`` -- permission loss; never retried;
* ``EDIT_HISTORY_INCONSISTENT`` -- malformed or untrusted reader behaviour;
  never retried.

A drift observed on any attempt is preserved even if a later attempt fails
transiently: the final result is ``HISTORY_DRIFT``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, fields, replace
from datetime import datetime, timezone
from typing import Any, Final, Mapping, Protocol, runtime_checkable

from .errors import IntakeError, IntakeReason
from .strictjson import canonical_json_bytes, sha256_hex

__all__ = [
    "EditRecord",
    "HistoryExpectation",
    "HistoryFingerprint",
    "HistoryReader",
    "IssueHistoryRead",
    "MAX_EDITS",
    "PageBoundary",
    "VersionBinding",
    "canonical_timestamp",
    "parse_utc_timestamp",
    "read_consensus",
]

#: Upper bound on accepted edit-history size (DoS guard, not a protocol limit).
MAX_EDITS: Final[int] = 5_000
#: Upper bound on accepted page count.
MAX_PAGES: Final[int] = 100

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_EDIT_ID_RE = re.compile(r"^[!-~]{1,128}$")
_NODE_ID_RE = re.compile(r"^[!-~]{1,256}$")
_CURSOR_RE = re.compile(r"^[!-~]{1,512}$")
_HISTORY_ATTESTATION_KEY: Final[bytes] = secrets.token_bytes(32)

#: Fixed diagnostic identifiers for reader failures.  The reader never controls
#: the text that reaches an ``IntakeError`` or a ``RoundOutcome``.
_READER_REASON_DETAILS: Final[Mapping[IntakeReason, str]] = {
    IntakeReason.EDIT_HISTORY_UNAVAILABLE: "reader_transient",
    IntakeReason.EDIT_HISTORY_FORBIDDEN: "reader_forbidden",
    IntakeReason.EDIT_HISTORY_INCONSISTENT: "reader_inconsistent",
    IntakeReason.HISTORY_DRIFT: "reader_drift",
}


@dataclass(frozen=True)
class EditRecord:
    """One ``userContentEdits`` node, in API order.

    ``deleted`` is a **required** field: a reader must state the deletion
    evidence explicitly, because an omitted flag defaulting to "not deleted"
    would silently pass as trustworthy history.
    """

    edit_id: str
    edited_at: str
    deleted: bool


@dataclass(frozen=True)
class PageBoundary:
    """Per-page identity, creation time, digest, timing and connection counts.

    The boundary is what makes a truncated or spliced pagination detectable:
    every page repeats the node identity, the Issue creation time, the current
    body digest and edit timing, so a page from another version of the Issue
    cannot be merged in.  Repository/Issue IDs are typed integers (a ``bool``
    that equals ``1`` is rejected).
    """

    page_index: int
    start_cursor: str | None
    end_cursor: str | None
    has_next_page: bool
    node_id: str
    repo_id: int
    issue_number: int
    created_at: str
    body_sha256: str
    last_edited_at: str | None
    edit_count: int
    total_count: int


@dataclass(frozen=True)
class IssueHistoryRead:
    """One complete paginated snapshot of the Issue node.

    A reader implementation returns this only after consuming the full
    ``userContentEdits`` connection.  ``edits`` is in API order and
    ``pages`` records every page boundary in traversal order.
    """

    node_id: str
    repo_id: int
    issue_number: int
    body_sha256: str
    created_at: str
    last_edited_at: str | None
    includes_created_edit: bool
    page_count: int
    total_count: int
    pages: tuple[PageBoundary, ...]
    edits: tuple[EditRecord, ...]

    @property
    def edit_ids_in_order(self) -> tuple[str, ...]:
        """Edit IDs in API order (the ordered component of the version)."""

        return tuple(edit.edit_id for edit in self.edits)

    @property
    def deleted_edit_ids(self) -> tuple[str, ...]:
        """IDs of edits the API reports as deleted/hidden."""

        return tuple(edit.edit_id for edit in self.edits if edit.deleted)

    def structural_key(self) -> bytes:
        """Canonical byte form used to compare two complete reads.

        Uses a plain deterministic serializer rather than the input-bound
        :func:`~agent_loop.intake.strictjson.canonical_json_bytes`: a maximum
        size history (``MAX_EDITS``) is legitimate data, not a parser bomb.
        The read has already been validated, so no untrusted value can reach
        the serializer unchecked.
        """

        payload: dict[str, Any] = {
            "node_id": self.node_id,
            "repo_id": self.repo_id,
            "issue_number": self.issue_number,
            "body_sha256": self.body_sha256,
            "created_at": self.created_at,
            "last_edited_at": self.last_edited_at,
            "includes_created_edit": self.includes_created_edit,
            "page_count": self.page_count,
            "total_count": self.total_count,
            "pages": [
                {
                    "page_index": page.page_index,
                    "start_cursor": page.start_cursor,
                    "end_cursor": page.end_cursor,
                    "has_next_page": page.has_next_page,
                    "node_id": page.node_id,
                    "repo_id": page.repo_id,
                    "issue_number": page.issue_number,
                    "created_at": page.created_at,
                    "body_sha256": page.body_sha256,
                    "last_edited_at": page.last_edited_at,
                    "edit_count": page.edit_count,
                    "total_count": page.total_count,
                }
                for page in self.pages
            ],
            "edits": [
                {"edit_id": edit.edit_id, "edited_at": edit.edited_at, "deleted": edit.deleted}
                for edit in self.edits
            ],
        }
        return json.dumps(
            payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")


@runtime_checkable
class HistoryReader(Protocol):
    """Transport abstraction for the authoritative ``Issue`` history read.

    Implementations may raise ``PermissionError`` (permission loss, never
    retried), ``TimeoutError``/``ConnectionError`` (transient, bounded retry) or
    an :class:`IntakeError` carrying one of the edit-history reasons.  Any other
    exception is treated as untrusted reader behaviour.
    """

    def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead: ...


@dataclass(frozen=True)
class VersionBinding:
    """The version an active freshness window is bound to.

    ``read_consensus`` compares every validated observation with this binding
    *before* requesting the second read, so an observed change cannot be lost to
    a later transient read failure.  The binding includes the Issue identity
    (node, repository and number): a different node with the same body digest and
    edit IDs is a different authoritative version.
    """

    node_id: str
    repo_id: int
    issue_number: int
    body_sha256: str
    edit_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not _NODE_ID_RE.match(self.node_id):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "binding_node_id")
        for field_name in ("repo_id", "issue_number"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, f"binding_{field_name}")
        if not isinstance(self.body_sha256, str) or not _DIGEST_RE.match(self.body_sha256):
            raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "binding_body_digest")
        object.__setattr__(self, "edit_ids", tuple(self.edit_ids))
        for edit_id in self.edit_ids:
            if not isinstance(edit_id, str) or not _EDIT_ID_RE.match(edit_id):
                raise IntakeError(IntakeReason.FRESHNESS_UNVERIFIED, "binding_edit_id")


@dataclass(frozen=True)
class HistoryExpectation:
    """What the protected ledger already knows about this Issue history."""

    repo_full_name: str
    repo_id: int
    issue_number: int
    known_prefix_edit_ids: tuple[str, ...] = ()
    node_id: str | None = None


@dataclass(frozen=True)
class HistoryFingerprint:
    """The version of an Issue body, attested by a successful double read.

    ``deleted_flags`` mirrors the observed per-edit deletion flags.  Every
    accepted fingerprint has all-``False`` flags because a deleted/hidden edit
    is rejected before a fingerprint can be produced; the field is kept so the
    recorded version makes that invariant explicit and auditable.
    """

    node_id: str
    repo_id: int
    issue_number: int
    body_sha256: str
    created_at: str
    last_edited_at: str | None
    includes_created_edit: bool
    edit_ids: tuple[str, ...]
    deleted_flags: tuple[bool, ...]
    page_count: int
    total_count: int
    fingerprint_sha256: str

    @property
    def has_edits(self) -> bool:
        return self.total_count > 0


def _fingerprint_attestation(fingerprint: HistoryFingerprint) -> bytes:
    payload = {}
    scalar_types = (str, int, bool, type(None))
    for definition in fields(HistoryFingerprint):
        value = getattr(fingerprint, definition.name)
        # Only immutable, exact builtins may participate in the signature and
        # in authorization comparisons after the signature is verified.
        if type(value) is tuple:
            if len(value) > MAX_EDITS or any(type(item) not in scalar_types for item in value):
                raise _inconsistent("fingerprint_fields")
        elif type(value) not in scalar_types:
            raise _inconsistent("fingerprint_fields")
        payload[definition.name] = value
    return hmac.new(
        _HISTORY_ATTESTATION_KEY, canonical_json_bytes(payload), hashlib.sha256
    ).digest()


def _require_consensus_fingerprint(fingerprint: object) -> HistoryFingerprint:
    if type(fingerprint) is not HistoryFingerprint:
        raise _inconsistent("fingerprint_type")
    try:
        attestation = getattr(fingerprint, "_attestation", None)
        if type(attestation) is not bytes or len(attestation) != hashlib.sha256().digest_size:
            raise _inconsistent("fingerprint_attestation")
        # Use the verified snapshot throughout authorization, including after
        # calls into the ledger, which may outlive the caller's original value.
        snapshot = replace(fingerprint)
        matches = hmac.compare_digest(attestation, _fingerprint_attestation(snapshot))
    except (AttributeError, IntakeError, OverflowError, TypeError, ValueError):
        raise _inconsistent("fingerprint_attestation") from None
    if not matches:
        raise _inconsistent("fingerprint_attestation")
    return snapshot


def parse_utc_timestamp(
    value: object,
    *,
    reason: IntakeReason = IntakeReason.EDIT_HISTORY_INCONSISTENT,
    detail: str = "timestamp",
) -> datetime:
    """Parse an offset-aware ISO-8601 timestamp into an exact UTC datetime.

    A naive timestamp (no offset) is rejected: it would silently depend on the
    host time zone and break fingerprint determinism.  Conversion into UTC may
    underflow/overflow for timestamps near the representable year range (for
    example the minimum year with a large positive offset); that is malformed
    history, not an internal error, and maps to a fixed diagnostic.
    """

    if not isinstance(value, str) or not value.strip():
        raise IntakeError(reason, detail)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError):
        raise IntakeError(reason, detail) from None
    if parsed.tzinfo is None:
        raise IntakeError(reason, detail)
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise IntakeError(reason, detail) from None


def canonical_timestamp(value: datetime) -> str:
    """Render a UTC datetime as the canonical ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``."""

    if not isinstance(value, datetime) or value.tzinfo is None:
        raise TypeError("canonical_timestamp requires an offset-aware datetime")
    try:
        text = value.astimezone(timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        raise IntakeError(
            IntakeReason.EDIT_HISTORY_INCONSISTENT, "timestamp_conversion"
        ) from None
    return text[:-6] + "Z" if text.endswith("+00:00") else text


def _inconsistent(detail: str) -> IntakeError:
    return IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, detail)


def _require_digest(value: object, detail: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.match(value):
        raise _inconsistent(detail)
    return value


def _require_text(value: object, detail: str, *, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not value or not pattern.match(value):
        raise _inconsistent(detail)
    return value


def _require_int(value: object, detail: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise _inconsistent(detail)
    return value


def _page_last_edited(page: PageBoundary) -> datetime | None:
    if page.last_edited_at is None:
        return None
    return parse_utc_timestamp(page.last_edited_at, detail="page_last_edited_at")


def _validate_read(read: IssueHistoryRead, expected: HistoryExpectation) -> None:
    """Structural and cross-read consistency checks for one complete read."""

    if not isinstance(read, IssueHistoryRead):
        raise _inconsistent("read_type")
    _require_text(read.node_id, "node_id", pattern=_NODE_ID_RE)
    if expected.node_id is not None and read.node_id != expected.node_id:
        raise IntakeError(IntakeReason.HISTORY_DRIFT, "node_id")
    _require_int(read.repo_id, "repo_id", minimum=1)
    _require_int(read.issue_number, "issue_number", minimum=1)
    if read.repo_id != expected.repo_id:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "read_repo_id")
    if read.issue_number != expected.issue_number:
        raise IntakeError(IntakeReason.HISTORY_DRIFT, "issue_number")
    _require_digest(read.body_sha256, "body_digest")
    created = parse_utc_timestamp(read.created_at, detail="created_at")
    if not isinstance(read.includes_created_edit, bool):
        raise _inconsistent("includes_created_edit_type")
    total_count = _require_int(read.total_count, "total_count")
    if total_count > MAX_EDITS:
        raise _inconsistent("history_bound")
    page_count = _require_int(read.page_count, "page_count", minimum=1)
    if page_count > MAX_PAGES:
        raise _inconsistent("page_bound")
    if not isinstance(read.pages, (tuple, list)) or not isinstance(read.edits, (tuple, list)):
        raise _inconsistent("collection_type")
    if len(read.pages) != page_count:
        raise _inconsistent("page_count_mismatch")
    if len(read.edits) != total_count:
        raise _inconsistent("edit_count_mismatch")
    if total_count == 0 and page_count != 1:
        # An empty history is a single empty page; extra empty pages are noise.
        raise _inconsistent("empty_history_pages")
    last_edited = (
        None
        if read.last_edited_at is None
        else parse_utc_timestamp(read.last_edited_at, detail="last_edited_at")
    )

    page_edit_total = 0
    for index, page in enumerate(read.pages):
        if not isinstance(page, PageBoundary):
            raise _inconsistent("page_type")
        if not isinstance(page.has_next_page, bool):
            # An omitted/None flag must never count as a confirmed final page.
            raise _inconsistent("page_flags")
        page_index = _require_int(page.page_index, "page_index")
        if page_index != index:
            raise _inconsistent("page_index")
        if page.node_id != read.node_id:
            raise _inconsistent("page_node_id")
        _require_int(page.repo_id, "page_repo_id", minimum=1)
        _require_int(page.issue_number, "page_issue_number", minimum=1)
        if page.repo_id != read.repo_id:
            raise _inconsistent("page_repo_id_mismatch")
        if page.issue_number != read.issue_number:
            raise _inconsistent("page_issue_number_mismatch")
        page_created = parse_utc_timestamp(page.created_at, detail="page_created_at")
        if page_created != created:
            raise _inconsistent("page_created_at")
        if page.body_sha256 != read.body_sha256:
            raise _inconsistent("page_body_digest")
        if _require_int(page.total_count, "page_total_count") != total_count:
            raise _inconsistent("page_total_count_mismatch")
        page_edits = _require_int(page.edit_count, "page_edit_count")
        if total_count > 0 and page_edits == 0:
            # An empty page (including an empty continuation page) proves no
            # progress through a non-empty connection.
            raise _inconsistent("page_empty")
        page_edit_total += page_edits
        if _page_last_edited(page) != last_edited:
            raise _inconsistent("page_last_edited_at")

        if index == 0:
            if page.start_cursor is not None:
                raise _inconsistent("first_page_cursor")
        else:
            previous = read.pages[index - 1]
            if not isinstance(previous.has_next_page, bool) or not previous.has_next_page:
                raise _inconsistent("page_chain_truncated")
            if page.start_cursor is None or page.start_cursor != previous.end_cursor:
                raise _inconsistent("page_cursor_gap")
        if index < len(read.pages) - 1 and not page.has_next_page:
            raise _inconsistent("page_chain_truncated")
        if page.has_next_page and page.end_cursor is None:
            raise _inconsistent("page_end_cursor")
        if page.has_next_page and page.start_cursor is not None and page.end_cursor == page.start_cursor:
            # A continuation whose cursor never moved cannot prove progress.
            raise _inconsistent("page_cursor_stalled")
        if page.start_cursor is not None:
            _require_text(page.start_cursor, "page_start_cursor", pattern=_CURSOR_RE)
        if page.end_cursor is not None:
            _require_text(page.end_cursor, "page_end_cursor", pattern=_CURSOR_RE)

    if read.pages[-1].has_next_page:
        raise _inconsistent("page_chain_not_final")
    if page_edit_total != total_count:
        raise _inconsistent("page_edit_total_mismatch")

    # A continuation cursor may legitimately appear once as the previous page's
    # end and once as the next page's start.  Repeats *within* either position
    # class, however, mean the chain looped instead of advancing.
    end_cursors = [page.end_cursor for page in read.pages if page.end_cursor is not None]
    start_cursors = [page.start_cursor for page in read.pages if page.start_cursor is not None]
    if len(end_cursors) != len(set(end_cursors)) or len(start_cursors) != len(set(start_cursors)):
        raise _inconsistent("page_cursor_repeated")

    edit_ids: list[str] = []
    edit_times: list[datetime] = []
    deleted = False
    for edit in read.edits:
        if not isinstance(edit, EditRecord):
            raise _inconsistent("edit_type")
        edit_ids.append(_require_text(edit.edit_id, "edit_id", pattern=_EDIT_ID_RE))
        edit_times.append(parse_utc_timestamp(edit.edited_at, detail="edit_time"))
        if not isinstance(edit.deleted, bool):
            raise _inconsistent("edit_deleted_flag")
        deleted = deleted or edit.deleted
    if len(set(edit_ids)) != len(edit_ids):
        raise _inconsistent("duplicate_edit_id")
    if deleted:
        # Hidden or deleted history means continuity cannot be proven: the
        # ADR requires BLOCKED, not "trust the remaining edits".
        raise _inconsistent("deleted_edit")
    if any(later < earlier for earlier, later in zip(edit_times, edit_times[1:])):
        raise _inconsistent("edit_order")
    if any(moment < created for moment in edit_times):
        raise _inconsistent("edit_before_created")

    if total_count == 0:
        if read.last_edited_at is not None:
            raise _inconsistent("empty_history_last_edited")
        if read.includes_created_edit:
            raise _inconsistent("empty_history_created_edit")
    else:
        if last_edited is None:
            raise _inconsistent("missing_last_edited")
        if last_edited != edit_times[-1]:
            raise _inconsistent("last_edited_mismatch")
        if not read.includes_created_edit:
            raise _inconsistent("created_edit_flag")
        if edit_times[0] != created:
            raise _inconsistent("created_edit_mismatch")

    known_prefix = tuple(expected.known_prefix_edit_ids)
    if known_prefix:
        if total_count < len(known_prefix):
            raise IntakeError(IntakeReason.HISTORY_DRIFT, "history_shorter_than_known")
        if tuple(edit_ids[: len(known_prefix)]) != known_prefix:
            raise IntakeError(IntakeReason.HISTORY_DRIFT, "known_prefix_changed")


def _build_fingerprint(read: IssueHistoryRead) -> HistoryFingerprint:
    created = canonical_timestamp(parse_utc_timestamp(read.created_at, detail="created_at"))
    last_edited = (
        None
        if read.last_edited_at is None
        else canonical_timestamp(parse_utc_timestamp(read.last_edited_at, detail="last_edited_at"))
    )
    edit_ids = read.edit_ids_in_order
    deleted_flags = tuple(edit.deleted for edit in read.edits)
    payload: dict[str, Any] = {
        "node_id": read.node_id,
        "repo_id": read.repo_id,
        "issue_number": read.issue_number,
        "body_sha256": read.body_sha256,
        "created_at": created,
        "last_edited_at": last_edited,
        "includes_created_edit": read.includes_created_edit,
        "edit_ids": list(edit_ids),
        "deleted_flags": list(deleted_flags),
        "page_count": read.page_count,
        "total_count": read.total_count,
    }
    fingerprint = HistoryFingerprint(
        node_id=read.node_id,
        repo_id=read.repo_id,
        issue_number=read.issue_number,
        body_sha256=read.body_sha256,
        created_at=created,
        last_edited_at=last_edited,
        includes_created_edit=read.includes_created_edit,
        edit_ids=edit_ids,
        deleted_flags=deleted_flags,
        page_count=read.page_count,
        total_count=read.total_count,
        fingerprint_sha256=sha256_hex(canonical_json_bytes(payload)),
    )
    # Keep the process-local proof out of the public dataclass fields.
    object.__setattr__(fingerprint, "_attestation", _fingerprint_attestation(fingerprint))
    return fingerprint


def _freeze_read(read: IssueHistoryRead) -> IssueHistoryRead:
    """Copy mutable collections into tuples so a reused reader buffer cannot
    change an observation that has already been validated."""

    return replace(read, pages=tuple(read.pages), edits=tuple(read.edits))


def _read_once(reader: HistoryReader, expected: HistoryExpectation) -> IssueHistoryRead:
    """Perform one validated read, classifying and sanitizing reader failures."""

    try:
        read = reader.read(expected.repo_full_name, expected.issue_number)
    except IntakeError as exc:
        # Re-raise only with a fixed diagnostic identifier; the reader's detail
        # text never reaches a caller, an outcome or an exception message.
        if exc.reason in _READER_REASON_DETAILS:
            raise IntakeError(exc.reason, _READER_REASON_DETAILS[exc.reason]) from None
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "reader_error") from None
    except PermissionError:
        raise IntakeError(IntakeReason.EDIT_HISTORY_FORBIDDEN, "reader_permission") from None
    except (TimeoutError, ConnectionError):
        raise IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "reader_timeout") from None
    except Exception:
        raise IntakeError(IntakeReason.EDIT_HISTORY_INCONSISTENT, "reader_error") from None
    if not isinstance(read, IssueHistoryRead):
        raise _inconsistent("reader_result_type")
    try:
        _validate_read(read, expected)
    except IntakeError:
        raise
    except Exception:
        # Validation runs inside the reader boundary: an unexpected failure
        # (e.g. a timestamp conversion that escaped its own guard) must become a
        # fixed history diagnostic instead of escaping run_round.
        raise IntakeError(
            IntakeReason.EDIT_HISTORY_INCONSISTENT, "history_validation_error"
        ) from None
    return read


def read_consensus(
    reader: HistoryReader,
    expected: HistoryExpectation,
    max_attempts: int = 2,
    active: VersionBinding | None = None,
) -> HistoryFingerprint:
    """Perform two full reads per attempt and return the agreed fingerprint.

    ``max_attempts`` counts *complete double reads*: each attempt reads the full
    paginated history twice.  Only explicitly transient failures are retried.
    A disagreement between the two reads is ``HISTORY_DRIFT`` and raises
    immediately (it is never retried, and no later transient error can downgrade
    it); malformed history and permission loss are rejected immediately too.

    The first read is validated, its comparison key captured and its collections
    frozen into tuples before the reader is invoked a second time: a reader that
    recycles a mutable buffer can neither make two different observations
    compare equal nor mutate the data used to build the agreed fingerprint.
    """

    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")
    if active is not None and not isinstance(active, VersionBinding):
        raise TypeError("active must be a VersionBinding or None")

    last_transient: IntakeError | None = None
    for _attempt in range(max_attempts):
        try:
            first = _read_once(reader, expected)
            first_key = first.structural_key()
            if active is not None and (
                first.node_id != active.node_id
                or first.repo_id != active.repo_id
                or first.issue_number != active.issue_number
                or first.body_sha256 != active.body_sha256
                or first.edit_ids_in_order != active.edit_ids
            ):
                # A validated observation already disagrees with the version the
                # active window is bound to: fail immediately, before a second
                # read (which could time out) can discard the observation.
                raise IntakeError(IntakeReason.HISTORY_DRIFT, "active_version_changed")
            first_snapshot = _freeze_read(first)
            second = _read_once(reader, expected)
        except IntakeError as exc:
            if exc.reason is IntakeReason.EDIT_HISTORY_UNAVAILABLE:
                last_transient = exc
                continue
            raise
        if first_key != second.structural_key():
            # An observed change invalidates immediately; retrying would let a
            # later consistent read of the *new* version hide it, and no
            # transient failure may ever downgrade it.
            raise IntakeError(IntakeReason.HISTORY_DRIFT, "read_mismatch")
        return _build_fingerprint(first_snapshot)
    raise last_transient if last_transient is not None else IntakeError(
        IntakeReason.EDIT_HISTORY_UNAVAILABLE, "reader_transient"
    )
