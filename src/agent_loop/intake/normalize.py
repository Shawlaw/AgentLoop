"""Manual Issue preparation: draft task + renderable envelope body (A02, R3).

Threat boundary
---------------
A manual Issue is *untrusted text*: it is not a command, a scope grant or a
merge approval.  This module is **preparation only**.  It validates a
maintainer-authored request and renders the exact envelope body the maintainer
must paste into the Issue; it returns *no* executable authority.  The execution
gate never accepts these fields directly: the only path to an allowed task is
``verify_task_from_body(approved_body_bytes, fingerprint, trusted)`` followed by
``authorize(...)``, so every executable field (task_id, source, type,
repository, priority, title, requirements, acceptance) is derived from the
approved body bytes and bound to their digest.

Preparation is fail-closed:

* repository ID/full name must match the trusted configuration;
* the Issue must be open and authored by a trusted maintainer (scanner-created
  Issues take the provenance path instead);
* title/requirements/acceptance are length-bounded and control characters are
  stripped; bidi/zero-width format characters are rejected outright;
* duplicate entries and empty lists are rejected;
* **every path declaration** (absolute, drive-qualified, backslash-separated,
  extensionless or ``..``-containing) is normalised and validated before scope
  matching: unsupported or ambiguous forms are rejected rather than skipped;
* a scalar/bytes/mapping scope grant is rejected (no character-wise iteration);
* the finished task object is validated against the frozen ``task`` schema
  before it is rendered.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Iterable, Mapping

from .authorization import scope_denial, validate_requested_path, validate_scope
from .envelope import CLOSE_MARKER, MAX_BODY_BYTES, OPEN_MARKER, parse_issue_body
from .errors import IntakeError, IntakeReason
from .identity import AuthorKind, IssueMetadata, TrustedConfig, validate_issue_author
from .schemas import validate_task
from .taskid import MAINTAINER_SOURCE, compute_maintainer_task_id

__all__ = [
    "MANUAL_TASK_TYPES",
    "PRIORITY_HINTS",
    "PreparedManualTask",
    "prepare_manual_task",
    "render_manual_issue_body",
]

MANUAL_TASK_TYPES: Final[frozenset[str]] = frozenset(
    {"feature", "bug", "docs", "test", "dependency"}
)
PRIORITY_HINTS: Final[frozenset[str]] = frozenset({"P0", "P1", "P2", "P3", "P4"})

_MAX_TITLE_LENGTH: Final[int] = 200
_MAX_ITEM_LENGTH: Final[int] = 2_000
_MAX_ITEMS: Final[int] = 40

# C0/C1 control characters (including NUL, newlines and tab).
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Invisible/format characters used for homoglyph and bidi trickery.
_FORMAT_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
# Display-only absolute URLs are removed before path scanning.
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S+")
# Characters that commonly wrap a path in prose; stripped from both ends.
_TRIM_CHARS: Final[str] = "\"'`()[]{}<>,;:!?。，、；：（）【】《》“”‘’"
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class PreparedManualTask:
    """A validated *draft* task plus the envelope body that must be approved.

    This object is preparation only and is deliberately not accepted by
    :func:`agent_loop.intake.authorization.authorize`; only a ``VerifiedTask``
    derived from the approved body bytes can reach the execution gate.
    """

    task: Mapping[str, Any]
    body: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.task, Mapping):
            raise IntakeError(IntakeReason.FIELD_INVALID, "prepared_task_type")
        if not isinstance(self.body, bytes) or not self.body:
            raise IntakeError(IntakeReason.FIELD_INVALID, "prepared_body_type")
        object.__setattr__(self, "task", MappingProxyType(dict(self.task)))


def _clean_text(value: object, *, field: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_type")
    if _FORMAT_RE.search(value):
        # Invisible format characters have no legitimate use in a task request
        # and would let two "identical" strings differ.
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_format_character")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates cannot be rendered into a UTF-8 Issue body.
        raise IntakeError(IntakeReason.FIELD_INVALID, f"{field}_encoding") from None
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


def _path_declarations(text: str) -> list[str]:
    """Return every path-like declaration in ``text`` (complete tokens only).

    A token is treated as a path declaration when it contains a path separator
    or a drive prefix, regardless of whether the leading/trailing punctuation or
    the path form is supported.  Unsupported forms are therefore *validated and
    rejected* instead of being skipped by a shallow regex.
    """

    without_urls = _URL_RE.sub(" ", text)
    declarations: list[str] = []
    for raw_token in without_urls.split():
        token = raw_token.strip(_TRIM_CHARS)
        if not token:
            continue
        if "/" in token or "\\" in token or _DRIVE_RE.match(token):
            declarations.append(token)
    return declarations


def _check_declarations(scope: tuple[str, ...], fields: Mapping[str, Iterable[str]]) -> None:
    for field, items in fields.items():
        for index, item in enumerate(items):
            for token in _path_declarations(item):
                try:
                    validated = validate_requested_path(token)
                except IntakeError as exc:
                    raise IntakeError(
                        IntakeReason.SCOPE_DENIED, f"{field}_{exc.detail}_at_{index}"
                    ) from None
                denial = scope_denial(scope, validated)
                if denial is not None:
                    raise IntakeError(
                        IntakeReason.SCOPE_DENIED, f"{field}_{denial}_at_{index}"
                    )


def render_manual_issue_body(task: Mapping[str, Any]) -> bytes:
    """Render the single v1 envelope body a maintainer must approve.

    The mapping is first converted to a plain ``dict`` so exactly the object that
    will be serialized is validated (a mapping proxy is not a JSON object for the
    schema validator).  The rendered bytes are then proven consumable by the
    intake parser: UTF-8 encodability, the 64 KiB body limit and the envelope /
    reserved-marker grammar are all enforced before the body is returned.
    """

    if not isinstance(task, Mapping):
        raise IntakeError(IntakeReason.FIELD_INVALID, "task_type")
    try:
        plain = dict(task)
    except Exception:
        # A mapping that fails to materialize is a malformed request: its raw
        # exception text must not escape the renderer.
        raise IntakeError(IntakeReason.FIELD_INVALID, "task_conversion") from None
    validate_task(plain)
    try:
        payload = json.dumps(plain, indent=2, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        raise IntakeError(IntakeReason.FIELD_INVALID, "task_serialization") from None
    try:
        body = f"{OPEN_MARKER}\n```json\n{payload}\n```\n{CLOSE_MARKER}\n".encode("utf-8")
    except UnicodeEncodeError:
        raise IntakeError(IntakeReason.FIELD_INVALID, "body_encoding") from None
    if len(body) > MAX_BODY_BYTES:
        raise IntakeError(IntakeReason.FIELD_INVALID, "body_too_large")
    try:
        parse_issue_body(body)
    except IntakeError:
        raise IntakeError(IntakeReason.FIELD_INVALID, "rendered_body_invalid") from None
    return body


def prepare_manual_task(
    *,
    issue_meta: IssueMetadata,
    trusted: TrustedConfig,
    authorization_scope: object,
    title: object,
    requirements: object,
    acceptance: object,
    task_type: str = "feature",
    priority_hint: str = "P2",
) -> PreparedManualTask:
    """Validate a manual request and return a draft task plus its envelope body.

    This is *preparation*: the returned values carry no execution authority.
    The maintainer posts ``body`` as the Issue body; only then can
    ``verify_task_from_body`` + ``authorize`` establish an approval.
    """

    if not isinstance(issue_meta, IssueMetadata):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "meta_type")
    if not isinstance(trusted, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    author = validate_issue_author(issue_meta, trusted)
    if author.kind is not AuthorKind.MAINTAINER:
        raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "author_not_maintainer")
    if issue_meta.state != "open":
        raise IntakeError(IntakeReason.ISSUE_NOT_OPEN, "issue_state")
    if not isinstance(task_type, str) or task_type not in MANUAL_TASK_TYPES:
        raise IntakeError(IntakeReason.FIELD_INVALID, "task_type")
    if not isinstance(priority_hint, str) or priority_hint not in PRIORITY_HINTS:
        raise IntakeError(IntakeReason.FIELD_INVALID, "priority_hint")

    scope = validate_scope(authorization_scope)
    task_id = compute_maintainer_task_id(trusted.repo_id, issue_meta.issue_number)

    clean_title = _clean_text(title, field="title", max_length=_MAX_TITLE_LENGTH)
    clean_requirements = _clean_items(
        requirements, field="requirements", max_items=_MAX_ITEMS, max_length=_MAX_ITEM_LENGTH
    )
    clean_acceptance = _clean_items(
        acceptance, field="acceptance", max_items=_MAX_ITEMS, max_length=_MAX_ITEM_LENGTH
    )
    _check_declarations(
        scope,
        {
            "title": (clean_title,),
            "requirements": clean_requirements,
            "acceptance": clean_acceptance,
        },
    )

    task: dict[str, Any] = {
        "schema_version": "1.0.0",
        "task_id": task_id,
        "source": MAINTAINER_SOURCE,
        "type": task_type,
        "repository": trusted.repo_full_name,
        "priority_hint": priority_hint,
        "title": clean_title,
        "requirements": clean_requirements,
        "acceptance": clean_acceptance,
    }
    validate_task(task)
    body = render_manual_issue_body(task)
    return PreparedManualTask(task=task, body=body)
