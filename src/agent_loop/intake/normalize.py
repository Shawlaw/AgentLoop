"""Normalize an authorized maintainer Issue into a frozen-schema task (A02).

Threat boundary
---------------
A manual Issue is *untrusted text*: it is not a command, a scope grant or a
merge approval.  :func:`normalize_manual_issue` builds the task object only
after the author has been proven to be an allowed maintainer actor, and it
deliberately ignores anything the body could claim about type, priority or
scope - those come from trusted-side metadata and the approved authorization
scope.

Normalization is fail-closed:

* repository ID/full name must match the trusted configuration;
* the Issue must be open and authored by a trusted maintainer (scanner-created
  Issues take the provenance path instead);
* title/requirements/acceptance are length-bounded and control characters are
  stripped; bidi/zero-width format characters are rejected outright;
* duplicate entries and empty lists are rejected;
* any file path named in the request must fall inside the approved scope;
* the finished object is validated against the frozen ``task`` schema before it
  is returned, so a normalization bug cannot emit an off-contract task.

The returned ``task_id`` is the AgentLoop-local maintainer ID; the caller must
record ``ManualIssueMeta.body_sha256`` (raw body bytes) together with that task
ID in the authorization ledger - :mod:`agent_loop.intake.authorization` binds
both.  Pass ``record=`` to verify the binding before the task is used.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final, Iterable

from .authorization import (
    AuthorizationRecord,
    scope_denial,
    validate_requested_path,
    validate_scope,
)
from .errors import IntakeError, IntakeReason
from .identity import (
    AuthorKind,
    IssueMetadata,
    TrustedConfig,
    validate_issue_author,
)
from .schemas import validate_task
from .taskid import MAINTAINER_SOURCE, compute_maintainer_task_id

__all__ = [
    "MANUAL_TASK_TYPES",
    "ManualIssueMeta",
    "PRIORITY_HINTS",
    "normalize_manual_issue",
]

MANUAL_TASK_TYPES: Final[frozenset[str]] = frozenset(
    {"feature", "bug", "docs", "test", "dependency"}
)
PRIORITY_HINTS: Final[frozenset[str]] = frozenset({"P0", "P1", "P2", "P3", "P4"})

_MAX_TITLE_LENGTH: Final[int] = 200
_MAX_ITEM_LENGTH: Final[int] = 2_000
_MAX_ITEMS: Final[int] = 40

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
# C0/C1 control characters (including NUL, newlines and tab).
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Invisible/format characters used for homoglyph and bidi trickery.
_FORMAT_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S+")
_PATH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_./\-])(?:[A-Za-z0-9_.\-]+/)+[A-Za-z0-9_.\-]+")
_FILE_EXTENSION_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.[A-Za-z0-9]{1,8}$")


@dataclass(frozen=True)
class ManualIssueMeta:
    """Trusted-side facts about a manual Issue request.

    ``task_type`` and ``priority_hint`` are supplied by the trusted caller (for
    example from the protected request configuration), never read out of the
    Issue body or its labels.
    """

    issue: IssueMetadata
    body_sha256: str
    task_type: str = "feature"
    priority_hint: str = "P2"

    def __post_init__(self) -> None:
        if not isinstance(self.issue, IssueMetadata):
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "meta_issue_type")
        if not isinstance(self.body_sha256, str) or not _DIGEST_RE.match(self.body_sha256):
            raise IntakeError(IntakeReason.DIGEST_MISMATCH, "meta_body_digest")
        if not isinstance(self.task_type, str) or self.task_type not in MANUAL_TASK_TYPES:
            raise IntakeError(IntakeReason.FIELD_INVALID, "meta_task_type")
        if not isinstance(self.priority_hint, str) or self.priority_hint not in PRIORITY_HINTS:
            raise IntakeError(IntakeReason.FIELD_INVALID, "meta_priority_hint")


def _clean_text(value: object, *, field: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_type")
    if _FORMAT_RE.search(value):
        # Invisible format characters have no legitimate use in a task request
        # and would let two "identical" strings differ.
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_format_character")
    cleaned = _CONTROL_RE.sub(" ", value)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_empty")
    if len(cleaned) > max_length:
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_too_long")
    return cleaned


def _clean_items(value: object, *, field: str, max_items: int, max_length: int) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_type")
    if not value:
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_empty")
    if len(value) > max_items:
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_too_many")
    cleaned: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        text = _clean_text(item, field=f"{field}_{index}", max_length=max_length)
        if text in seen:
            raise IntakeError(IntakeReason.DUPLICATE_ITEM, f"{field}_{index}")
        seen.add(text)
        cleaned.append(text)
    return cleaned


def _declared_file_paths(text: str) -> list[str]:
    """Extract explicit repository file paths from a free-text line.

    URLs are removed first (they are display references, never fetch targets)
    and only tokens whose last segment carries a file extension are considered,
    so prose such as ``owner/repository`` is not mistaken for a path.
    """

    without_urls = _URL_RE.sub(" ", text)
    tokens = _PATH_TOKEN_RE.findall(without_urls)
    return [token for token in tokens if _FILE_EXTENSION_RE.match(token.rsplit("/", 1)[-1])]


def _check_declared_paths(scope: tuple[str, ...], items: Iterable[str], *, field: str) -> None:
    """Require every declared file path to pass the same validation as scope.

    Extracted paths go through :func:`agent_loop.intake.authorization.validate_requested_path`
    first, exactly like :func:`require_scope` does, so a token that starts with
    an approved prefix but contains ``..`` traversal is rejected instead of
    matching lexically.  Diagnostics keep only fixed codes, never the path text.
    """

    for index, item in enumerate(items):
        for path in _declared_file_paths(item):
            try:
                validated = validate_requested_path(path)
            except IntakeError as exc:
                raise IntakeError(
                    IntakeReason.SCOPE_DENIED, f"{field}_{exc.detail}_at_{index}"
                ) from None
            denial = scope_denial(scope, validated)
            if denial is not None:
                raise IntakeError(
                    IntakeReason.SCOPE_DENIED, f"{field}_{denial}_at_{index}"
                )


def normalize_manual_issue(
    issue_meta: ManualIssueMeta,
    trusted: TrustedConfig,
    authorization_scope: Iterable[str],
    title: object,
    requirements: object,
    acceptance: object,
    *,
    record: AuthorizationRecord | None = None,
) -> dict[str, Any]:
    """Return a schema-valid ``source=maintainer`` task or raise.

    ``record`` is optional for composition with callers that only normalize,
    but any caller about to *act* on the task must pass the approved record so
    that task ID, body digest, actor, scope and policy revision are proven to
    match the approval.
    """

    if not isinstance(issue_meta, ManualIssueMeta):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "meta_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")

    issue = issue_meta.issue
    author = validate_issue_author(issue, trusted)
    if author.kind is not AuthorKind.MAINTAINER:
        raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "author_not_maintainer")
    if issue.state != "open":
        raise IntakeError(IntakeReason.ISSUE_NOT_OPEN, "issue_state")

    scope = validate_scope(authorization_scope)
    task_id = compute_maintainer_task_id(trusted.repo_id, issue.issue_number)

    clean_title = _clean_text(title, field="title", max_length=_MAX_TITLE_LENGTH)
    clean_requirements = _clean_items(
        requirements, field="requirements", max_items=_MAX_ITEMS, max_length=_MAX_ITEM_LENGTH
    )
    clean_acceptance = _clean_items(
        acceptance, field="acceptance", max_items=_MAX_ITEMS, max_length=_MAX_ITEM_LENGTH
    )
    _check_declared_paths(scope, clean_requirements, field="requirements")
    _check_declared_paths(scope, clean_acceptance, field="acceptance")

    if record is not None:
        _verify_binding(record, task_id, issue_meta, trusted, scope, author.actor.actor_id)

    task: dict[str, Any] = {
        "schema_version": "1.0.0",
        "task_id": task_id,
        "source": MAINTAINER_SOURCE,
        "type": issue_meta.task_type,
        "repository": trusted.repo_full_name,
        "priority_hint": issue_meta.priority_hint,
        "title": clean_title,
        "requirements": clean_requirements,
        "acceptance": clean_acceptance,
    }
    validate_task(task)
    return task


def _verify_binding(
    record: AuthorizationRecord,
    task_id: str,
    issue_meta: ManualIssueMeta,
    trusted: TrustedConfig,
    scope: tuple[str, ...],
    actor_id: int,
) -> None:
    if not isinstance(record, AuthorizationRecord):
        raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, "record_type")
    if record.revoked_at is not None:
        raise IntakeError(IntakeReason.AUTHORIZATION_REVOKED, "record_revoked")
    if record.repo_id != trusted.repo_id:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "record_repo_id")
    if record.issue_number != issue_meta.issue.issue_number:
        raise IntakeError(IntakeReason.HISTORY_DRIFT, "record_issue_number")
    if record.task_id != task_id:
        raise IntakeError(IntakeReason.TASK_ID_MISMATCH, "record_task_id")
    if record.body_sha256 != issue_meta.body_sha256:
        raise IntakeError(IntakeReason.DIGEST_MISMATCH, "record_body_digest")
    if record.actor_id != actor_id:
        raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "record_actor_mismatch")
    if record.policy_revision != trusted.policy_revision:
        raise IntakeError(IntakeReason.AUTHORIZATION_STALE, "record_policy_revision")
    if tuple(record.scope) != tuple(scope):
        raise IntakeError(IntakeReason.SCOPE_DENIED, "record_scope_mismatch")
