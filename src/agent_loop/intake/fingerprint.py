"""Authoritative Issue history fingerprints from a double full read (A02).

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
* each page boundary must carry the same node identity, body digest, edit time
  and connection counts as the read itself, and the cursor chain must reach the
  last page;
* edit IDs must be unique and the count must equal ``totalCount``;
* ``lastEditedAt`` must align with the last edit, ``includesCreatedEdit`` and
  the created edit must align with ``createdAt``;
* deleted/hidden edits, truncated or missing pages, permission errors and
  drifting reads are rejections, never a downgrade to "trust the body".
* previously recorded history (from the authorization ledger) must be an
  ordered prefix of the new read; a rewritten prefix is ``HISTORY_DRIFT``.

Reauthorization is required whenever the fingerprint changes, including when the
body bytes revert to their previous value.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Final, Protocol, runtime_checkable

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
    """Per-page identity, digest, timing and connection counts.

    The boundary is what makes a truncated or spliced pagination detectable:
    every page repeats the node identity plus the current body digest and edit
    timing, so a page from another version of the Issue cannot be merged in.
    """

    page_index: int
    start_cursor: str | None
    end_cursor: str | None
    has_next_page: bool
    node_id: str
    repo_id: int
    issue_number: int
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

    Implementations may raise any exception for transport/permission failures;
    :func:`read_consensus` converts them to ``EDIT_HISTORY_UNAVAILABLE`` and
    never treats an exception as "no edits".
    """

    def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead: ...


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
    """The authoritative, double-read version of an Issue body.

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


def parse_utc_timestamp(
    value: object,
    *,
    reason: IntakeReason = IntakeReason.EDIT_HISTORY_INCONSISTENT,
    detail: str = "timestamp",
) -> datetime:
    """Parse an offset-aware ISO-8601 timestamp into an exact UTC datetime.

    A naive timestamp (no offset) is rejected: it would silently depend on the
    host time zone and break fingerprint determinism.
    """

    if not isinstance(value, str) or not value.strip():
        raise IntakeError(reason, detail)
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise IntakeError(reason, detail) from None
    if parsed.tzinfo is None:
        raise IntakeError(reason, detail)
    return parsed.astimezone(timezone.utc)


def canonical_timestamp(value: datetime) -> str:
    """Render a UTC datetime as the canonical ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``."""

    if not isinstance(value, datetime) or value.tzinfo is None:
        raise TypeError("canonical_timestamp requires an offset-aware datetime")
    text = value.astimezone(timezone.utc).isoformat()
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
        if page.repo_id != read.repo_id:
            raise _inconsistent("page_repo_id")
        if page.issue_number != read.issue_number:
            raise _inconsistent("page_issue_number")
        if page.body_sha256 != read.body_sha256:
            raise _inconsistent("page_body_digest")
        if _require_int(page.total_count, "page_total_count") != total_count:
            raise _inconsistent("page_total_count_mismatch")
        page_edit_total += _require_int(page.edit_count, "page_edit_count")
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
    return HistoryFingerprint(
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


def _freeze_read(read: IssueHistoryRead) -> IssueHistoryRead:
    """Copy mutable collections into tuples so a reused reader buffer cannot
    change an observation that has already been recorded."""

    return replace(read, pages=tuple(read.pages), edits=tuple(read.edits))


def _read_once(reader: HistoryReader, expected: HistoryExpectation) -> IssueHistoryRead:
    try:
        read = reader.read(expected.repo_full_name, expected.issue_number)
    except IntakeError:
        raise
    except Exception as exc:
        raise IntakeError(
            IntakeReason.EDIT_HISTORY_UNAVAILABLE, f"reader_{type(exc).__name__}"
        ) from None
    if not isinstance(read, IssueHistoryRead):
        raise IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "reader_result_type")
    _validate_read(read, expected)
    return _freeze_read(read)


def read_consensus(
    reader: HistoryReader,
    expected: HistoryExpectation,
    max_attempts: int = 2,
) -> HistoryFingerprint:
    """Perform two full reads per attempt and return the agreed fingerprint.

    ``max_attempts`` counts *complete double reads*: each attempt reads the full
    paginated history twice.  Drifting reads and transient unavailability are
    re-read up to that bound and then rejected (``HISTORY_DRIFT`` /
    ``EDIT_HISTORY_UNAVAILABLE``).  Structural inconsistency (truncated pages,
    deleted edits, mismatched counts) is rejected immediately - re-reading
    cannot make untrustworthy history trustworthy.

    The first read is validated and snapshotted into immutable tuples, and its
    comparison key is captured, *before* the reader is invoked a second time, so
    a reader that recycles a mutable list cannot make two different
    observations compare equal.
    """

    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")

    last_error: IntakeError | None = None
    for _attempt in range(max_attempts):
        try:
            first = _read_once(reader, expected)
            first_key = first.structural_key()
            second = _read_once(reader, expected)
        except IntakeError as exc:
            if exc.reason is IntakeReason.EDIT_HISTORY_UNAVAILABLE:
                last_error = exc
                continue
            raise
        if first_key == second.structural_key():
            return _build_fingerprint(first)
        last_error = IntakeError(IntakeReason.HISTORY_DRIFT, "read_mismatch")
    raise last_error if last_error is not None else IntakeError(
        IntakeReason.EDIT_HISTORY_UNAVAILABLE, "no_attempts"
    )
