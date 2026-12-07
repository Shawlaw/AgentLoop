"""Trust anchors, actor identity and scanner provenance (A02).

Threat boundary
---------------
Trust comes **only** from protected configuration (:class:`TrustedConfig`) and
from the protected scan ledger.  Issue authors, labels, logins, workflow
display names, self-claimed links and artefacts are untrusted data:

* an author is trusted because of its immutable numeric actor ID, never because
  its login looks like a bot or a maintainer;
* ``github-actions[bot]`` alone authorizes nothing;
* a scanner-created task additionally requires a full provenance match against
  the protected ledger (source repo/workflow/run/attempt/SHA/event/actor/app and
  task ID / target repo / body digest);
* labels are filtering hints only and are never consulted here.

Every mismatch raises :class:`IntakeError` with a stable reason code
(``AUTHOR_NOT_TRUSTED``, ``REPOSITORY_MISMATCH``, ``UPSTREAM_NOT_ALLOWED``,
``SCANNER_PROVENANCE_MISMATCH``, ...).  There is no "trust on first use".
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, Mapping, Protocol, runtime_checkable

from .errors import IntakeError, IntakeReason
from .strictjson import canonical_json_bytes, sha256_hex
from .taskid import (
    UPSTREAM_SOURCE,
    is_task_id,
    validate_ref,
    validate_repository,
)

__all__ = [
    "ActorIdentity",
    "AuthorKind",
    "AuthorizedAuthor",
    "IssueMetadata",
    "IssueMetadataReader",
    "ScanLedgerEntry",
    "ScanRunEvidence",
    "ScannerIdentity",
    "ScannerProvenance",
    "ScannerTaskRecord",
    "TrustedConfig",
    "UpstreamAllowance",
    "authorize_scanner_issue",
    "trusted_config_fingerprint",
    "validate_issue_author",
    "validate_scanner_provenance",
    "validate_task_repository",
    "validate_upstream",
]

_LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_WORKFLOW_PATH_RE = re.compile(r"^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$")
_EVENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_UPSTREAM_TYPES: Final[frozenset[str]] = frozenset(
    {"upstream.port", "upstream.security", "upstream.history-reset"}
)
_ISSUE_STATES: Final[frozenset[str]] = frozenset({"open", "closed"})


def _require_positive_int(value: object, *, field_name: str, reason: IntakeReason) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise IntakeError(reason, f"invalid_{field_name}")
    return value


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value >= 1


@dataclass(frozen=True)
class ActorIdentity:
    """GitHub actor identity.

    ``actor_id`` is the only authorization input; ``login`` is display-only and
    is validated to a GitHub-compatible shape so it cannot forge log lines.
    """

    actor_id: int
    login: str

    def __post_init__(self) -> None:
        _require_positive_int(self.actor_id, field_name="actor_id", reason=IntakeReason.AUTHOR_NOT_TRUSTED)
        if not isinstance(self.login, str) or not _LOGIN_RE.match(self.login):
            raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "invalid_login")


@dataclass(frozen=True)
class UpstreamAllowance:
    """One allowlisted upstream: repository, complete ref prefix, allowed SHAs."""

    repository: str
    ref_prefix: str
    shas: frozenset[str]

    def __post_init__(self) -> None:
        reason = IntakeReason.CONFIG_INVALID
        try:
            validate_repository(self.repository)
            if not isinstance(self.ref_prefix, str) or not self.ref_prefix.startswith("refs/"):
                raise IntakeError(reason, "upstream_ref_prefix")
            validate_ref(self.ref_prefix + "x")
            shas = frozenset(self.shas)
        except IntakeError as exc:
            if exc.reason is reason:
                raise
            raise IntakeError(reason, "upstream_allowance") from None
        if not shas:
            raise IntakeError(reason, "upstream_sha_set_empty")
        for sha in shas:
            if not isinstance(sha, str) or not _SHA_RE.match(sha):
                raise IntakeError(reason, "upstream_sha_invalid")
        object.__setattr__(self, "shas", shas)

    def allows_ref(self, ref: str) -> bool:
        return isinstance(ref, str) and ref.startswith(self.ref_prefix)

    def allows_sha(self, sha: str | None) -> bool:
        """``None`` is the protocol's explicit null baseline and is always valid."""

        if sha is None:
            return True
        return isinstance(sha, str) and sha in self.shas


@dataclass(frozen=True)
class ScannerIdentity:
    """Trusted scanner machine identity (the source repo's audit workflow)."""

    repo_id: int
    workflow_id: int
    workflow_path: str
    workflow_ref: str
    app_id: int
    runner_actor_id: int
    allowed_events: frozenset[str] = field(
        default_factory=lambda: frozenset({"workflow_dispatch", "schedule", "repository_dispatch"})
    )

    def __post_init__(self) -> None:
        reason = IntakeReason.CONFIG_INVALID
        for name in ("repo_id", "workflow_id", "app_id", "runner_actor_id"):
            _require_positive_int(getattr(self, name), field_name=name, reason=reason)
        if not isinstance(self.workflow_path, str) or not _WORKFLOW_PATH_RE.match(self.workflow_path):
            raise IntakeError(reason, "workflow_path")
        try:
            validate_ref(self.workflow_ref)
        except IntakeError:
            raise IntakeError(reason, "workflow_ref") from None
        events = frozenset(self.allowed_events)
        if not events:
            raise IntakeError(reason, "allowed_events_empty")
        for event in events:
            if not isinstance(event, str) or not _EVENT_RE.match(event):
                raise IntakeError(reason, "allowed_event_invalid")
        object.__setattr__(self, "allowed_events", events)


@dataclass(frozen=True)
class TrustedConfig:
    """Protected control-plane configuration for one repository.

    Only this object may declare who is trusted.  It is never built from Issue
    content, labels, environment variables or model output.
    """

    repo_full_name: str
    repo_id: int
    upstreams: tuple[UpstreamAllowance, ...]
    maintainer_actor_ids: frozenset[int]
    scanner: ScannerIdentity
    policy_revision: int

    def __post_init__(self) -> None:
        reason = IntakeReason.CONFIG_INVALID
        try:
            validate_repository(self.repo_full_name)
        except IntakeError:
            raise IntakeError(reason, "repo_full_name") from None
        _require_positive_int(self.repo_id, field_name="repo_id", reason=reason)
        _require_positive_int(self.policy_revision, field_name="policy_revision", reason=reason)
        upstreams = tuple(self.upstreams)
        for allowance in upstreams:
            if not isinstance(allowance, UpstreamAllowance):
                raise IntakeError(reason, "upstreams_type")
        maintainers = frozenset(self.maintainer_actor_ids)
        for actor_id in maintainers:
            _require_positive_int(actor_id, field_name="maintainer_actor_id", reason=reason)
        if not isinstance(self.scanner, ScannerIdentity):
            raise IntakeError(reason, "scanner_type")
        if self.scanner.runner_actor_id in maintainers:
            # The same immutable actor cannot be both a human approver and the
            # machine scanner: the two authorization paths must stay disjoint.
            raise IntakeError(reason, "actor_overlap")
        object.__setattr__(self, "upstreams", upstreams)
        object.__setattr__(self, "maintainer_actor_ids", maintainers)


def trusted_config_fingerprint(cfg: TrustedConfig) -> str:
    """Return a stable digest of every protected trust anchor.

    Binds: repository identity, policy revision, the upstream allowlist
    (repository, ref prefix and allowed SHAs), the maintainer actor set and the
    complete scanner identity.  A task verified under one fingerprint must not
    be authorized after any of those anchors change.
    """

    if not isinstance(cfg, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    upstreams = sorted(
        (
            {
                "repository": allowance.repository,
                "ref_prefix": allowance.ref_prefix,
                "shas": sorted(allowance.shas),
            }
            for allowance in cfg.upstreams
        ),
        key=lambda item: (item["repository"], item["ref_prefix"], tuple(item["shas"])),
    )
    scanner = cfg.scanner
    payload = {
        "repo_full_name": cfg.repo_full_name,
        "repo_id": cfg.repo_id,
        "policy_revision": cfg.policy_revision,
        "upstreams": upstreams,
        "maintainer_actor_ids": sorted(cfg.maintainer_actor_ids),
        "scanner": {
            "repo_id": scanner.repo_id,
            "workflow_id": scanner.workflow_id,
            "workflow_path": scanner.workflow_path,
            "workflow_ref": scanner.workflow_ref,
            "app_id": scanner.app_id,
            "runner_actor_id": scanner.runner_actor_id,
            "allowed_events": sorted(scanner.allowed_events),
        },
    }
    return sha256_hex(canonical_json_bytes(payload))


_ISSUE_NODE_RE = re.compile(r"^[!-~]{1,256}$")


@dataclass(frozen=True)
class IssueMetadata:
    """API-returned identity of the Issue being consumed (untrusted values).

    ``state`` is required: an omitted state must never default to "open".  The
    ``node_id`` is the GraphQL global node ID of the Issue and binds the
    metadata to the exact node whose edit history was read.
    """

    repo_full_name: str
    repo_id: int
    issue_id: int
    issue_number: int
    author: ActorIdentity
    node_id: str
    state: str
    labels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not _ISSUE_NODE_RE.fullmatch(self.node_id):
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "node_id")
        if not isinstance(self.repo_full_name, str) or not self.repo_full_name:
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "repo_full_name")
        for name in ("repo_id", "issue_id", "issue_number"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                # ``bool``/``float`` must never coerce to the trusted integer.
                raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, name)
        if type(self.author) is not ActorIdentity:
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "author")
        if type(self.state) is not str or self.state not in {"open", "closed"}:
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "state")
        if not isinstance(self.labels, (tuple, list)):
            raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "labels")
        for label in self.labels:
            if type(label) is not str or not label:
                raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "labels")
        object.__setattr__(self, "labels", tuple(self.labels))


def _snapshot_issue_metadata(meta: object) -> IssueMetadata:
    """Validate the raw reader or caller response and return a checked copy."""

    reason = IntakeReason.ISSUE_METADATA_INVALID
    if type(meta) is not IssueMetadata:
        raise IntakeError(reason, "meta_type")
    try:
        repo_full_name = meta.repo_full_name
        node_id = meta.node_id
        if type(repo_full_name) is not str or type(node_id) is not str:
            raise IntakeError(reason, "meta_identity")
        author = meta.author
        if type(author) is not ActorIdentity:
            raise IntakeError(reason, "author_type")
        actor_id, login = author.actor_id, author.login
        if not _is_positive_int(actor_id) or type(login) is not str or not _LOGIN_RE.fullmatch(login):
            raise IntakeError(reason, "author_fields")
        return IssueMetadata(
            repo_full_name=repo_full_name,
            repo_id=meta.repo_id,
            issue_id=meta.issue_id,
            issue_number=meta.issue_number,
            author=ActorIdentity(actor_id, login),
            node_id=node_id,
            state=meta.state,
            labels=meta.labels,
        )
    except (AttributeError, TypeError):
        raise IntakeError(reason, "meta_fields") from None


@runtime_checkable
class IssueMetadataReader(Protocol):
    """Transport abstraction for the authoritative Issue author/state read.

    A round must obtain the Issue's current author and state from the same node
    whose edit history it just read; reusing a snapshot taken outside the round
    is not acceptable.  Implementations raise on backend failure; the round
    translates every failure to a fixed reason.
    """

    def read_issue(self, repo_full_name: str, issue_number: int) -> IssueMetadata: ...


class AuthorKind(str, Enum):
    """Why an author passed :func:`validate_issue_author`."""

    MAINTAINER = "maintainer"
    SCANNER = "scanner"


@dataclass(frozen=True)
class AuthorizedAuthor:
    """Result of author trust validation.

    ``kind is SCANNER`` is **not** authorization on its own: the caller must
    additionally pass ``validate_scanner_provenance`` (or use
    :func:`authorize_scanner_issue`), which checks the protected scan ledger.
    """

    kind: AuthorKind
    actor: ActorIdentity

    @property
    def requires_scanner_provenance(self) -> bool:
        return self.kind is AuthorKind.SCANNER


def validate_task_repository(task: Mapping[str, Any], cfg: TrustedConfig) -> str:
    """Require the task's target repository to equal the trusted repository."""

    if not isinstance(task, Mapping):
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "task_not_object")
    repository = task.get("repository")
    if not isinstance(repository, str) or not repository:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "repository_missing")
    if repository != cfg.repo_full_name:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "target_repository")
    return repository


def validate_upstream(task: Mapping[str, Any], cfg: TrustedConfig) -> UpstreamAllowance:
    """Match an untrusted upstream section against the protected allowlist.

    The comparison URL and the commit list are display-only: the authoritative
    fetch target is the allowlisted repository/ref/SHA triple returned here.
    """

    if not isinstance(task, Mapping):
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "task_not_object")
    source = task.get("source")
    task_type = task.get("type")
    if source != UPSTREAM_SOURCE:
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "source_not_upstream")
    if not isinstance(task_type, str) or task_type not in _UPSTREAM_TYPES:
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "type_not_upstream")

    upstream = task.get("upstream")
    if not isinstance(upstream, Mapping):
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "upstream_missing")
    for name in ("repository", "ref", "to_sha"):
        if name not in upstream:
            raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, f"upstream_missing_{name}")

    repository = upstream.get("repository")
    candidates = [
        allowance for allowance in cfg.upstreams if allowance.repository == repository
    ]
    if not candidates:
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "upstream_repository")

    ref = validate_ref(upstream.get("ref"))
    matched = [allowance for allowance in candidates if allowance.allows_ref(ref)]
    if not matched:
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "upstream_ref")

    from_sha = upstream.get("from_sha")
    to_sha = upstream.get("to_sha")
    if to_sha is None or not isinstance(to_sha, str) or not _SHA_RE.match(to_sha):
        raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "upstream_to_sha")
    for allowance in matched:
        if allowance.allows_sha(from_sha) and allowance.allows_sha(to_sha):
            return allowance
    raise IntakeError(IntakeReason.UPSTREAM_NOT_ALLOWED, "upstream_sha")


def validate_issue_author(meta: IssueMetadata, cfg: TrustedConfig) -> AuthorizedAuthor:
    """Classify the Issue author using immutable IDs only.

    Labels are intentionally ignored: ``trusted`` / ``bot`` labels are attacker
    controlled.  A scanner actor classification still requires ledger-backed
    provenance before the task may proceed.
    """

    if not isinstance(meta, IssueMetadata):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "meta_type")
    if not isinstance(cfg, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    if meta.repo_id != cfg.repo_id:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "repo_id")
    if meta.repo_full_name != cfg.repo_full_name:
        raise IntakeError(IntakeReason.REPOSITORY_MISMATCH, "repo_full_name")
    if not _is_positive_int(meta.issue_id):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "issue_id")
    if not _is_positive_int(meta.issue_number):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "issue_number")
    if meta.state not in _ISSUE_STATES:
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "issue_state")
    if not isinstance(meta.author, ActorIdentity):
        raise IntakeError(IntakeReason.ISSUE_METADATA_INVALID, "author_type")

    actor_id = meta.author.actor_id
    if actor_id in cfg.maintainer_actor_ids:
        return AuthorizedAuthor(kind=AuthorKind.MAINTAINER, actor=meta.author)
    if actor_id == cfg.scanner.runner_actor_id:
        return AuthorizedAuthor(kind=AuthorKind.SCANNER, actor=meta.author)
    raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "actor_id")


@dataclass(frozen=True)
class ScanRunEvidence:
    """API-returned evidence about the workflow run that created the task.

    Every field is untrusted until it matches the protected scan ledger.
    ``display_title`` is display-only and never compared.
    """

    source_repo_id: int
    workflow_id: int
    workflow_path: str
    workflow_ref: str
    run_id: int
    run_attempt: int
    issue_number: int
    head_sha: str
    event: str
    actor: ActorIdentity
    app_id: int
    conclusion: str
    display_title: str = ""


@dataclass(frozen=True)
class ScanLedgerEntry:
    """Protected scan-ledger record written by the trusted scanner itself.

    The ledger attests the workflow path/ref, the machine actor/app identity and
    the target Issue number in addition to the run identity, so a scanner-task
    approval can be bound to one specific Issue and cannot be replayed for
    another one.
    """

    task_id: str
    source_repo_id: int
    workflow_id: int
    workflow_path: str
    workflow_ref: str
    source_sha: str
    run_id: int
    run_attempt: int
    event: str
    actor_id: int
    app_id: int
    target_repo_id: int
    target_repository: str
    target_issue_number: int
    body_sha256: str
    recorded_at: str = ""


@dataclass(frozen=True)
class ScannerTaskRecord:
    """The task as reconstructed from the Issue body (untrusted)."""

    task_id: str
    target_repository: str
    body_sha256: str
    source_sha: str


_RUN_EVIDENCE_FIELDS: Final[tuple[str, ...]] = (
    "actor",
    "source_repo_id",
    "workflow_id",
    "workflow_path",
    "workflow_ref",
    "run_id",
    "run_attempt",
    "head_sha",
    "app_id",
    "event",
    "conclusion",
    "issue_number",
)

_LEDGER_ENTRY_FIELDS: Final[tuple[str, ...]] = (
    "task_id",
    "target_repository",
    "target_repo_id",
    "target_issue_number",
    "body_sha256",
    "source_repo_id",
    "source_sha",
    "workflow_id",
    "workflow_path",
    "workflow_ref",
    "run_id",
    "run_attempt",
    "actor_id",
    "app_id",
    "event",
)

_RECORD_FIELDS: Final[tuple[str, ...]] = (
    "task_id",
    "target_repository",
    "body_sha256",
    "source_sha",
)

_SCANNER_PROVENANCE_KEY: Final[bytes] = secrets.token_bytes(32)

_PROVENANCE_FIELDS: Final[tuple[str, ...]] = (
    "task_id",
    "target_repo_id",
    "target_repository",
    "target_issue_number",
    "body_sha256",
    "source_repo_id",
    "source_sha",
    "workflow_id",
    "workflow_path",
    "workflow_ref",
    "run_id",
    "run_attempt",
    "actor_id",
    "app_id",
    "event",
    "policy_fingerprint",
)


def _provenance_payload(fields: Mapping[str, Any]) -> bytes:
    return canonical_json_bytes({name: fields[name] for name in _PROVENANCE_FIELDS})


def _provenance_signature(fields: Mapping[str, Any]) -> str:
    return hmac.new(
        _SCANNER_PROVENANCE_KEY, _provenance_payload(fields), hashlib.sha256
    ).hexdigest()


class ScannerProvenance:
    """Opaque scanner attestation issued only by the protected validation path.

    Direct construction, ``copy``/``deepcopy`` and ``dataclasses.replace`` are
    all rejected, and the field values are bound to a process-private HMAC so a
    later in-place rewrite or a forged instance cannot pass
    :func:`require_scanner_provenance_fields`.  Instances are minted exclusively
    by :func:`validate_scanner_provenance` after it has checked the protected
    scan ledger and the run evidence.
    """

    __slots__ = ("_fields", "_signature")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("ScannerProvenance is issued only by validate_scanner_provenance")

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("ScannerProvenance is immutable")

    def __delattr__(self, name: str) -> None:
        raise TypeError("ScannerProvenance is immutable")

    def __copy__(self) -> "ScannerProvenance":
        raise TypeError("ScannerProvenance cannot be copied")

    def __deepcopy__(self, memo: Any) -> "ScannerProvenance":
        raise TypeError("ScannerProvenance cannot be deep-copied")

    def __reduce__(self) -> Any:
        raise TypeError("ScannerProvenance cannot be pickled")

    def __getattr__(self, name: str) -> Any:
        fields = object.__getattribute__(self, "_fields")
        try:
            return fields[name]
        except KeyError:
            raise AttributeError(name) from None

    def __repr__(self) -> str:
        return "ScannerProvenance(<issued>)"

    def as_mapping(self) -> Mapping[str, Any]:
        return MappingProxyType(dict(self._fields))

    def _signature_ok(self) -> bool:
        return hmac.compare_digest(self._signature, _provenance_signature(self._fields))

    @classmethod
    def _issue(cls, fields: Mapping[str, Any]) -> "ScannerProvenance":
        ordered = {name: fields[name] for name in _PROVENANCE_FIELDS}
        instance = object.__new__(cls)
        object.__setattr__(instance, "_fields", MappingProxyType(ordered))
        object.__setattr__(instance, "_signature", _provenance_signature(ordered))
        return instance


_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")


def require_scanner_provenance_fields(provenance: object) -> Mapping[str, Any]:
    """Return the attested fields, or raise ``SCANNER_PROVENANCE_MISMATCH``.

    Only the exact issued type is accepted -- a subclass could override field
    access or the signature check -- and the stored fields are read through
    ``object.__getattribute__`` so no overridable attribute hook participates.
    Forged, copied, tampered, uninitialised or unpickled values are rejected
    with a fixed diagnostic.
    """

    if type(provenance) is not ScannerProvenance:  # noqa: E721 - exact type required
        raise IntakeError(IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_type")
    try:
        fields = object.__getattribute__(provenance, "_fields")
        signature = object.__getattribute__(provenance, "_signature")
    except (AttributeError, KeyError):
        raise IntakeError(
            IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_uninitialised"
        ) from None
    except TypeError:
        raise IntakeError(
            IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_corrupt"
        ) from None
    if not isinstance(fields, Mapping) or not isinstance(signature, str):
        raise IntakeError(IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_corrupt")
    if not _SIGNATURE_RE.fullmatch(signature):
        # A malformed signature must be rejected before ``compare_digest``
        # (which raises on non-ASCII input) and with a fixed diagnostic.
        raise IntakeError(IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_corrupt")
    try:
        expected = _provenance_signature(fields)
        matched = hmac.compare_digest(signature, expected)
    except (IntakeError, KeyError, TypeError, UnicodeError, ValueError):
        raise IntakeError(
            IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_corrupt"
        ) from None
    if not matched:
        raise IntakeError(IntakeReason.SCANNER_PROVENANCE_MISMATCH, "provenance_signature")
    return MappingProxyType(dict(fields))


def _provenance_mismatch(detail: str) -> IntakeError:
    return IntakeError(IntakeReason.SCANNER_PROVENANCE_MISMATCH, detail)


def validate_scanner_provenance(
    record: ScannerTaskRecord,
    run_evidence: ScanRunEvidence,
    ledger_entry: ScanLedgerEntry,
    cfg: TrustedConfig,
) -> ScannerProvenance:
    """Require a complete, ledger-backed scanner provenance match.

    Checks source repository, workflow id/path/ref, run id/attempt, head SHA,
    event, actor id, app id, conclusion, target Issue number, task ID, target
    repository and body digest.  Any single divergence is
    ``SCANNER_PROVENANCE_MISMATCH``; the ``github-actions[bot]`` login is never
    sufficient on its own, and an attestation for one Issue cannot be replayed
    for another because the Issue number is part of both the ledger record and
    the run evidence.
    """

    if not isinstance(cfg, TrustedConfig):
        raise IntakeError(IntakeReason.CONFIG_INVALID, "config_type")
    if not isinstance(run_evidence, ScanRunEvidence):
        raise _provenance_mismatch("run_evidence_type")
    if not isinstance(ledger_entry, ScanLedgerEntry):
        raise _provenance_mismatch("ledger_entry_type")
    if not isinstance(record, ScannerTaskRecord):
        raise _provenance_mismatch("record_type")
    scanner = cfg.scanner

    if (
        type(record) is not ScannerTaskRecord
        or type(run_evidence) is not ScanRunEvidence
        or type(ledger_entry) is not ScanLedgerEntry
    ):
        raise _provenance_mismatch("input_type")
    try:
        for name in _RUN_EVIDENCE_FIELDS:
            object.__getattribute__(run_evidence, name)
        for name in _LEDGER_ENTRY_FIELDS:
            object.__getattribute__(ledger_entry, name)
        for name in _RECORD_FIELDS:
            object.__getattribute__(record, name)
        actor = run_evidence.actor
        if type(actor) is not ActorIdentity:
            raise _provenance_mismatch("actor")
        actor_id, actor_login = actor.actor_id, actor.login
    except AttributeError:
        raise _provenance_mismatch("incomplete_input") from None
    if type(actor_login) is not str or not _LOGIN_RE.fullmatch(actor_login):
        raise _provenance_mismatch("actor")
    for value, detail in (
        (scanner.repo_id, "scanner_repo_id"),
        (scanner.workflow_id, "scanner_workflow_id"),
        (scanner.app_id, "scanner_app_id"),
        (scanner.runner_actor_id, "scanner_actor_id"),
        (cfg.repo_id, "config_repo_id"),
        (run_evidence.source_repo_id, "run_source_repo_id"),
        (ledger_entry.source_repo_id, "ledger_source_repo_id"),
        (run_evidence.workflow_id, "run_workflow_id"),
        (ledger_entry.workflow_id, "ledger_workflow_id"),
        (run_evidence.app_id, "run_app_id"),
        (ledger_entry.app_id, "ledger_app_id"),
        (ledger_entry.actor_id, "ledger_actor_id"),
        (ledger_entry.target_repo_id, "ledger_target_repo_id"),
        (ledger_entry.run_id, "ledger_run_id"),
        (ledger_entry.run_attempt, "ledger_run_attempt"),
        (actor_id, "actor_id"),
    ):
        if not _is_positive_int(value):
            raise _provenance_mismatch(detail)
    for value, pattern, detail in (
        (run_evidence.workflow_path, _WORKFLOW_PATH_RE, "workflow_path"),
        (ledger_entry.workflow_path, _WORKFLOW_PATH_RE, "ledger_workflow_path"),
        (run_evidence.head_sha, _SHA_RE, "head_sha"),
        (ledger_entry.source_sha, _SHA_RE, "ledger_source_sha"),
        (record.source_sha, _SHA_RE, "source_sha"),
        (run_evidence.event, _EVENT_RE, "event"),
        (ledger_entry.event, _EVENT_RE, "ledger_event"),
        (record.body_sha256, _DIGEST_RE, "body_digest"),
        (ledger_entry.body_sha256, _DIGEST_RE, "ledger_body_digest_format"),
    ):
        if type(value) is not str or not pattern.fullmatch(value):
            raise _provenance_mismatch(detail)
    for value, validate, detail in (
        (run_evidence.workflow_ref, validate_ref, "workflow_ref"),
        (ledger_entry.workflow_ref, validate_ref, "ledger_workflow_ref"),
        (record.target_repository, validate_repository, "target_repository"),
        (ledger_entry.target_repository, validate_repository, "ledger_target_repository"),
    ):
        if type(value) is not str:
            raise _provenance_mismatch(detail)
        try:
            validate(value)
        except IntakeError:
            raise _provenance_mismatch(detail) from None
    if type(run_evidence.conclusion) is not str or run_evidence.conclusion != "success":
        raise _provenance_mismatch("conclusion")
    if type(ledger_entry.task_id) is not str or not is_task_id(ledger_entry.task_id):
        raise _provenance_mismatch("ledger_task_id")
    if type(record.task_id) is not str or not is_task_id(record.task_id):
        raise _provenance_mismatch("task_id")

    if run_evidence.source_repo_id != scanner.repo_id:
        raise _provenance_mismatch("source_repo_id")
    if ledger_entry.source_repo_id != scanner.repo_id:
        raise _provenance_mismatch("ledger_source_repo_id")
    if run_evidence.workflow_id != scanner.workflow_id:
        raise _provenance_mismatch("workflow_id")
    if ledger_entry.workflow_id != scanner.workflow_id:
        raise _provenance_mismatch("ledger_workflow_id")
    if run_evidence.workflow_path != scanner.workflow_path:
        raise _provenance_mismatch("workflow_path")
    if ledger_entry.workflow_path != scanner.workflow_path:
        raise _provenance_mismatch("ledger_workflow_path")
    if run_evidence.workflow_ref != scanner.workflow_ref:
        raise _provenance_mismatch("workflow_ref")
    if ledger_entry.workflow_ref != scanner.workflow_ref:
        raise _provenance_mismatch("ledger_workflow_ref")
    if not _is_positive_int(run_evidence.run_id):
        raise _provenance_mismatch("run_id")
    if not _is_positive_int(run_evidence.run_attempt):
        raise _provenance_mismatch("run_attempt")
    if run_evidence.run_id != ledger_entry.run_id:
        raise _provenance_mismatch("ledger_run_id")
    if run_evidence.run_attempt != ledger_entry.run_attempt:
        raise _provenance_mismatch("ledger_run_attempt")
    if run_evidence.head_sha != ledger_entry.source_sha:
        raise _provenance_mismatch("ledger_source_sha")
    if actor_id != scanner.runner_actor_id:
        raise _provenance_mismatch("actor_id")
    if ledger_entry.actor_id != scanner.runner_actor_id:
        raise _provenance_mismatch("ledger_actor_id")
    if run_evidence.app_id != scanner.app_id:
        raise _provenance_mismatch("app_id")
    if ledger_entry.app_id != scanner.app_id:
        raise _provenance_mismatch("ledger_app_id")
    if run_evidence.event != ledger_entry.event:
        raise _provenance_mismatch("ledger_event")
    if run_evidence.event not in scanner.allowed_events:
        raise _provenance_mismatch("event")
    if not _is_positive_int(run_evidence.issue_number):
        raise _provenance_mismatch("issue_number")
    if not _is_positive_int(ledger_entry.target_issue_number):
        raise _provenance_mismatch("target_issue_number")
    if run_evidence.issue_number != ledger_entry.target_issue_number:
        raise _provenance_mismatch("ledger_issue_number")
    if record.task_id != ledger_entry.task_id:
        raise _provenance_mismatch("task_id")
    if record.target_repository != ledger_entry.target_repository:
        raise _provenance_mismatch("target_repository")
    if record.target_repository != cfg.repo_full_name:
        raise _provenance_mismatch("target_repository_trusted")
    if ledger_entry.target_repo_id != cfg.repo_id:
        raise _provenance_mismatch("target_repo_id")
    if record.body_sha256 != ledger_entry.body_sha256:
        raise _provenance_mismatch("ledger_body_digest")
    if record.source_sha != ledger_entry.source_sha:
        raise _provenance_mismatch("source_sha")

    return ScannerProvenance._issue(
        {
            "task_id": ledger_entry.task_id,
            "target_repo_id": ledger_entry.target_repo_id,
            "target_repository": ledger_entry.target_repository,
            "target_issue_number": ledger_entry.target_issue_number,
            "body_sha256": ledger_entry.body_sha256,
            "source_repo_id": ledger_entry.source_repo_id,
            "source_sha": ledger_entry.source_sha,
            "workflow_id": ledger_entry.workflow_id,
            "workflow_path": ledger_entry.workflow_path,
            "workflow_ref": ledger_entry.workflow_ref,
            "run_id": ledger_entry.run_id,
            "run_attempt": ledger_entry.run_attempt,
            "actor_id": ledger_entry.actor_id,
            "app_id": ledger_entry.app_id,
            "event": ledger_entry.event,
            "policy_fingerprint": trusted_config_fingerprint(cfg),
        }
    )


def authorize_scanner_issue(
    meta: IssueMetadata,
    record: ScannerTaskRecord,
    run_evidence: ScanRunEvidence,
    ledger_entry: ScanLedgerEntry,
    cfg: TrustedConfig,
) -> ScannerProvenance:
    """Composite gate for scanner-created Issues.

    The author must be the trusted machine actor, the full provenance must match
    the protected ledger, and the attestation must be bound to *this* Issue and
    repository (a maintainer-authored Issue cannot use this path, and an
    attestation minted for another Issue or repository is rejected).
    """

    author = validate_issue_author(meta, cfg)
    if author.kind is not AuthorKind.SCANNER:
        raise IntakeError(IntakeReason.AUTHOR_NOT_TRUSTED, "author_not_scanner")
    provenance = validate_scanner_provenance(record, run_evidence, ledger_entry, cfg)
    provenance_fields = require_scanner_provenance_fields(provenance)
    if provenance_fields["target_issue_number"] != meta.issue_number:
        raise _provenance_mismatch("issue_binding")
    if provenance_fields["target_repo_id"] != meta.repo_id:
        raise _provenance_mismatch("repo_id_binding")
    if provenance_fields["target_repository"] != meta.repo_full_name:
        raise _provenance_mismatch("repo_name_binding")
    return provenance
