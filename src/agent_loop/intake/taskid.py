"""Deterministic task identifiers for upstream and maintainer tasks (A02).

Threat boundary
---------------
A ``task_id`` is the idempotency key the whole control plane uses to bind
authorization, ledger entries, leases and evidence to one Issue.  It is derived
*only* from trusted configuration and API-returned identity fields, never from
Issue prose, labels, comments or display links.

Two schemes exist:

* ``compute_upstream_task_id`` reproduces the frozen protocol rule
  (``task-`` + SHA-256 of the compact ASCII JSON array
  ``[source, target_repo, upstream_repo, ref, from_sha, to_sha, event_kind,
  event_key]``).  ``verify_upstream_task_id`` recomputes it so a task whose
  ``task_id`` does not match its own fields is rejected with
  ``TASK_ID_MISMATCH``.
* ``compute_maintainer_task_id`` is an **AgentLoop-local** scheme for manual
  tasks (no upstream consumer defines one).  It hashes the canonical JSON
  object ``{"kind": "maintainer", "repo_id": ..., "issue_number": ...}``.  It
  never replaces or overrides an upstream task ID, and because it hashes a
  different structure than the upstream array, the two namespaces cannot
  collide by construction.

All functions are pure and deterministic; identical inputs always produce the
identical ID on every platform.
"""

from __future__ import annotations

import re
from typing import Any, Final, Mapping

from .errors import IntakeError, IntakeReason
from .strictjson import canonical_json_bytes, sha256_hex

__all__ = [
    "MAINTAINER_SOURCE",
    "TASK_ID_PREFIX",
    "UPSTREAM_SOURCE",
    "compute_maintainer_task_id",
    "compute_upstream_task_id",
    "expected_upstream_task_id",
    "is_task_id",
    "parse_event_id",
    "validate_ref",
    "validate_repository",
    "verify_upstream_task_id",
]

#: ``source`` value of protocol-defined upstream tasks.
UPSTREAM_SOURCE: Final[str] = "upstream-sync"
#: ``source`` value of manually requested tasks.
MAINTAINER_SOURCE: Final[str] = "maintainer"
TASK_ID_PREFIX: Final[str] = "task-"

_TASK_ID_RE = re.compile(r"^task-[0-9a-f]{64}$")
_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_EVENT_KIND_RE = re.compile(r"^[a-z][a-z0-9.-]{0,31}$")
_EVENT_KEY_RE = re.compile(r"^[!-~]{1,200}$")
_REF_PREFIXES: Final[tuple[str, ...]] = ("refs/heads/", "refs/tags/")


def validate_repository(value: object) -> str:
    """Validate a ``owner/name`` repository full name (case preserved)."""

    if not isinstance(value, str) or not _REPOSITORY_RE.fullmatch(value) or len(value) > 140:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_repository_name")
    owner, _, name = value.partition("/")
    if owner in {".", ".."} or name in {".", ".."}:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_repository_name")
    return value


def _validate_sha(value: object, *, field: str, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not _SHA_RE.match(value):
        raise IntakeError(IntakeReason.TASK_ID_INVALID, f"invalid_sha_{field}")
    return value


def validate_ref(value: object) -> str:
    """Validate a complete ``refs/heads/...`` or ``refs/tags/...`` ref name.

    Ambiguous or abbreviated refs (``main``, ``refs/heads//x``,
    ``refs/heads/../main``, trailing ``.``/``.lock`` components) are rejected:
    the trusted configuration allowlists a *complete* ref, so accepting a short
    form would let untrusted data choose which ref is fetched.
    """

    if not isinstance(value, str) or not value or len(value) > 200:
        raise IntakeError(IntakeReason.REF_INVALID, "ref_missing")
    if not value.startswith(_REF_PREFIXES):
        raise IntakeError(IntakeReason.REF_INVALID, "ref_prefix")
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in value):
        raise IntakeError(IntakeReason.REF_INVALID, "ref_characters")
    if ".." in value or "@{" in value or "//" in value or value.endswith("/") or value.endswith("."):
        raise IntakeError(IntakeReason.REF_INVALID, "ref_ambiguous")
    segments = value.split("/")
    if len(segments) < 3:
        raise IntakeError(IntakeReason.REF_INVALID, "ref_empty")
    for segment in segments[2:]:
        if not segment or segment.startswith(".") or segment.endswith(".lock"):
            raise IntakeError(IntakeReason.REF_INVALID, "ref_segment")
    return value


def _validate_event_token(value: object, *, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise IntakeError(IntakeReason.TASK_ID_INVALID, f"invalid_{field}")
    return value


def parse_event_id(event_id: object) -> tuple[str, str]:
    """Split ``event_id`` into ``(event_kind, event_key)`` at the first colon."""

    if not isinstance(event_id, str) or ":" not in event_id:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_event_id")
    kind, _, key = event_id.partition(":")
    if not kind or not key:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_event_id")
    _validate_event_token(kind, pattern=_EVENT_KIND_RE, field="event_kind")
    _validate_event_token(key, pattern=_EVENT_KEY_RE, field="event_key")
    return kind, key


def compute_upstream_task_id(
    target_repo: str,
    upstream_repo: str,
    ref: str,
    from_sha: str | None,
    to_sha: str,
    event_kind: str,
    event_key: str,
) -> str:
    """Return the protocol-defined idempotency key of an upstream event.

    Array order is fixed by Issue Task Protocol 1.0.0; ``from_sha`` keeps the
    JSON ``null`` baseline.  Serialization is compact ASCII with no spaces.
    """

    elements: list[str | None] = [
        UPSTREAM_SOURCE,
        validate_repository(target_repo),
        validate_repository(upstream_repo),
        validate_ref(ref),
        _validate_sha(from_sha, field="from_sha", allow_none=True),
        _validate_sha(to_sha, field="to_sha"),
        _validate_event_token(event_kind, pattern=_EVENT_KIND_RE, field="event_kind"),
        _validate_event_token(event_key, pattern=_EVENT_KEY_RE, field="event_key"),
    ]
    return TASK_ID_PREFIX + sha256_hex(canonical_json_bytes(elements))


_UPSTREAM_FIELDS: Final[tuple[str, ...]] = (
    "repository",
    "ref",
    "from_sha",
    "to_sha",
    "event_id",
)


def _upstream_section(task: Mapping[str, Any]) -> Mapping[str, Any]:
    if not isinstance(task, Mapping):
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "task_not_object")
    source = task.get("source")
    if source != UPSTREAM_SOURCE:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "source_not_upstream")
    upstream = task.get("upstream")
    if not isinstance(upstream, Mapping):
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "upstream_missing")
    for field in _UPSTREAM_FIELDS:
        if field not in upstream:
            raise IntakeError(IntakeReason.TASK_ID_INVALID, f"missing_{field}")
    return upstream


def expected_upstream_task_id(task: Mapping[str, Any]) -> str:
    """Recompute the protocol task ID from an untrusted task object."""

    upstream = _upstream_section(task)
    repository = task.get("repository")
    if not isinstance(repository, str):
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "repository_missing")
    event_kind, event_key = parse_event_id(upstream["event_id"])
    return compute_upstream_task_id(
        target_repo=repository,
        upstream_repo=upstream["repository"],  # type: ignore[arg-type]
        ref=upstream["ref"],  # type: ignore[arg-type]
        from_sha=upstream["from_sha"],  # type: ignore[arg-type]
        to_sha=upstream["to_sha"],  # type: ignore[arg-type]
        event_kind=event_kind,
        event_key=event_key,
    )


def verify_upstream_task_id(task: Mapping[str, Any]) -> None:
    """Fail with ``TASK_ID_MISMATCH`` unless ``task_id`` matches its fields."""

    expected = expected_upstream_task_id(task)
    actual = task.get("task_id")
    if not isinstance(actual, str) or actual != expected:
        raise IntakeError(IntakeReason.TASK_ID_MISMATCH, "recomputed_id_differs")


def compute_maintainer_task_id(repo_id: int, issue_number: int) -> str:
    """Return the AgentLoop-local stable ID of a manual Issue task.

    ``repo_id`` is GitHub's immutable repository ID and ``issue_number`` the
    per-repository Issue number, so the pair is stable across restarts and
    renames.  This scheme is local to AgentLoop: it is not part of the frozen
    upstream protocol and never overrides an upstream ``task_id``.
    """

    if isinstance(repo_id, bool) or not isinstance(repo_id, int) or repo_id < 1:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_repo_id")
    if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number < 1:
        raise IntakeError(IntakeReason.TASK_ID_INVALID, "invalid_issue_number")
    payload = {"kind": MAINTAINER_SOURCE, "repo_id": repo_id, "issue_number": issue_number}
    return TASK_ID_PREFIX + sha256_hex(canonical_json_bytes(payload))


def is_task_id(value: object) -> bool:
    """Return whether ``value`` has the shape of a computed task ID."""

    return isinstance(value, str) and bool(_TASK_ID_RE.fullmatch(value))
