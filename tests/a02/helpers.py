"""Shared fakes, fixtures and builders for the A02 test suite.

Everything here is synthetic and offline: fake monotonic clock, scripted
history readers, fixture-loaded trusted configuration.  No network, no real
GitHub IDs, no credentials.
"""

from __future__ import annotations

import contextlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from agent_loop.intake.authorization import (
    AuthorizationRecord,
    VerifiedTask,
    verify_task_from_body,
)
from agent_loop.intake.envelope import CLOSE_MARKER, OPEN_MARKER
from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.fingerprint import (
    EditRecord,
    HistoryExpectation,
    HistoryFingerprint,
    IssueHistoryRead,
    PageBoundary,
    read_consensus,
)
from agent_loop.intake.identity import (
    ActorIdentity,
    IssueMetadata,
    ScanLedgerEntry,
    ScanRunEvidence,
    ScannerIdentity,
    ScannerProvenance,
    ScannerTaskRecord,
    TrustedConfig,
    UpstreamAllowance,
    validate_scanner_provenance,
)
from agent_loop.intake.strictjson import sha256_hex
from agent_loop.intake.taskid import compute_maintainer_task_id, expected_upstream_task_id

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parents[2]
CONTRACT_FIXTURES = ROOT / "contracts" / "issue-task" / "v1" / "fixtures"

FROM_SHA = "a" * 40
TO_SHA = "b" * 40
SCAN_SHA = "c" * 40
REPO_FULL_NAME = "Example/Camera"
REPO_ID = 4242
ISSUE_NUMBER = 7
ISSUE_DB_ID = 880001
MAINTAINER_ACTOR_ID = 9001
SECOND_MAINTAINER_ACTOR_ID = 9002
SCANNER_REPO_ID = 5555
SCANNER_RUNNER_ACTOR_ID = 7777
POLICY_REVISION = 3
NODE_ID = "I_kwDOExampleNode"
DEFAULT_BODY = b"Synthetic maintainer request body\n"
DEFAULT_SCOPE = ("src/agent_loop/intake", "tests/a02")
BASE_TIMESTAMP = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def fixture_text(name: str) -> str:
    return fixture_bytes(name).decode("utf-8")


def fixture_json(name: str) -> Any:
    return json.loads(fixture_text(name))


def contract_fixture_json(name: str) -> Any:
    return json.loads((CONTRACT_FIXTURES / name).read_text(encoding="utf-8"))


def manual_body() -> bytes:
    return fixture_json("manual_issue.json")["body"].encode("utf-8")


# ---------------------------------------------------------------------------
# misc helpers
# ---------------------------------------------------------------------------


def digest(data: bytes | str) -> str:
    return sha256_hex(data)


def timestamp(hours: float = 0.0) -> str:
    moment = BASE_TIMESTAMP + timedelta(hours=hours)
    return moment.isoformat().replace("+00:00", "Z")


class FakeClock:
    """Deterministic monotonic clock; no sleeping anywhere in the suite."""

    def __init__(self, start: float = 0.0) -> None:
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now

    def set(self, value: float) -> None:
        self._now = float(value)


@contextlib.contextmanager
def expect_reason(reason: IntakeReason) -> Iterator[None]:
    """Assert that the block raises ``IntakeError`` with exactly ``reason``."""

    try:
        yield
    except IntakeError as exc:
        if exc.reason is not reason:
            raise AssertionError(
                f"expected reason {reason.value}, got {exc.reason.value} ({exc.detail})"
            ) from None
    else:
        raise AssertionError(f"expected reason {reason.value}, but no IntakeError was raised")


def make_envelope_body(
    payload: Any = None,
    *,
    payload_text: str | None = None,
    before: str = "",
    after: str = "",
    open_marker: str = OPEN_MARKER,
    close_marker: str = CLOSE_MARKER,
    language: str = "json",
) -> bytes:
    """Build a synthetic Issue body around one fenced payload block."""

    if payload_text is None:
        document = {"schema_version": "1.0.0"} if payload is None else payload
        payload_text = json.dumps(document, indent=2, ensure_ascii=False)
    body = (
        f"{before}{open_marker}\n```{language}\n{payload_text}\n```\n{close_marker}{after}"
    )
    return body.encode("utf-8")


# ---------------------------------------------------------------------------
# tasks
# ---------------------------------------------------------------------------


def make_task(
    *,
    target_repo: str = REPO_FULL_NAME,
    upstream_repo: str = "Example/Upstream",
    ref: str = "refs/heads/main",
    from_sha: str | None = FROM_SHA,
    to_sha: str = TO_SHA,
    event_id: str = "commit-range:range",
    task_type: str = "upstream.port",
    priority_hint: str = "P2",
    title: str = "Synthetic upstream range",
    requirements: Sequence[str] = ("Assess both commits; port applicable behavior",),
    acceptance: Sequence[str] = ("Record disposition and tests",),
    source: str = "upstream-sync",
    include_upstream: bool = True,
    commits: Sequence[str] | None = None,
    compare_url: str | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Build a schema-valid upstream task with its protocol ``task_id``."""

    task: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source": source,
        "type": task_type,
        "repository": target_repo,
        "priority_hint": priority_hint,
        "title": title,
        "requirements": list(requirements),
        "acceptance": list(acceptance),
    }
    if include_upstream:
        task["upstream"] = {
            "repository": upstream_repo,
            "ref": ref,
            "from_sha": from_sha,
            "to_sha": to_sha,
            "event_id": event_id,
            "commits": list(commits) if commits is not None else [to_sha],
            "compare_url": compare_url
            or f"https://github.com/{upstream_repo}/compare/{from_sha}...{to_sha}",
        }
    if task_id is not None:
        task["task_id"] = task_id
    elif source == "upstream-sync" and include_upstream:
        task["task_id"] = expected_upstream_task_id(task)
    else:
        task["task_id"] = compute_maintainer_task_id(REPO_ID, ISSUE_NUMBER)
    return task


# ---------------------------------------------------------------------------
# history reads and fingerprints
# ---------------------------------------------------------------------------


def _as_edit(item: Any) -> EditRecord:
    if isinstance(item, EditRecord):
        return item
    if isinstance(item, str):
        raise TypeError("edits must be (edit_id, edited_at[, deleted]) tuples")
    values = tuple(item)
    if len(values) == 2:
        return EditRecord(edit_id=values[0], edited_at=values[1], deleted=False)
    return EditRecord(edit_id=values[0], edited_at=values[1], deleted=bool(values[2]))


def _page_edit_counts(total: int, requested: int) -> list[int]:
    pages = max(1, min(int(requested), max(1, total)))
    base, remainder = divmod(total, pages)
    return [base + (1 if index < remainder else 0) for index in range(pages)]


def make_pages(
    *,
    edit_counts: Sequence[int],
    total_count: int,
    node_id: str,
    repo_id: int,
    issue_number: int,
    created_at: str,
    body_sha256: str,
    last_edited_at: str | None,
) -> tuple[PageBoundary, ...]:
    pages: list[PageBoundary] = []
    for index, count in enumerate(edit_counts):
        has_next = index < len(edit_counts) - 1
        pages.append(
            PageBoundary(
                page_index=index,
                start_cursor=None if index == 0 else f"cursor-{index}",
                end_cursor=f"cursor-{index + 1}" if has_next else None,
                has_next_page=has_next,
                node_id=node_id,
                repo_id=repo_id,
                issue_number=issue_number,
                created_at=created_at,
                body_sha256=body_sha256,
                last_edited_at=last_edited_at,
                edit_count=count,
                total_count=total_count,
            )
        )
    return tuple(pages)


def make_read(
    *,
    body: bytes | str = DEFAULT_BODY,
    edits: Sequence[Any] = (),
    created_at: str | None = None,
    node_id: str = NODE_ID,
    repo_id: int = REPO_ID,
    issue_number: int = ISSUE_NUMBER,
    page_count: int = 1,
    body_sha256: str | None = None,
) -> IssueHistoryRead:
    """Build one complete, internally consistent paginated history read."""

    created = created_at or timestamp(0.0)
    records = tuple(_as_edit(item) for item in edits)
    digest_value = body_sha256 or digest(body)
    total = len(records)
    last_edited = records[-1].edited_at if records else None
    counts = _page_edit_counts(total, page_count)
    pages = make_pages(
        edit_counts=counts,
        total_count=total,
        node_id=node_id,
        repo_id=repo_id,
        issue_number=issue_number,
        created_at=created,
        body_sha256=digest_value,
        last_edited_at=last_edited,
    )
    return IssueHistoryRead(
        node_id=node_id,
        repo_id=repo_id,
        issue_number=issue_number,
        body_sha256=digest_value,
        created_at=created,
        last_edited_at=last_edited,
        includes_created_edit=bool(total),
        page_count=len(counts),
        total_count=total,
        pages=pages,
        edits=records,
    )


def make_edited_read(
    edit_count: int = 2,
    *,
    body: bytes | str = DEFAULT_BODY,
    page_count: int = 1,
    created_at: str | None = None,
    **kwargs: Any,
) -> IssueHistoryRead:
    """Build a read whose first edit is the creation edit and whose edits grow in time."""

    created = created_at or timestamp(0.0)
    edits = [
        (f"edit-{index + 1}", created if index == 0 else timestamp(float(index)))
        for index in range(edit_count)
    ]
    return make_read(
        body=body, edits=edits, created_at=created, page_count=page_count, **kwargs
    )


def fixture_read(name: str) -> IssueHistoryRead:
    data = fixture_json(name)
    edits = [
        (item["edit_id"], item["edited_at"], bool(item.get("deleted", False)))
        for item in data["edits"]
    ]
    return make_read(
        body=data["body"],
        edits=edits,
        created_at=data["created_at"],
        node_id=data["node_id"],
        repo_id=data["repo_id"],
        issue_number=data["issue_number"],
        page_count=data["page_count"],
    )


class ScriptedReader:
    """History reader returning a fixed script of reads/exceptions."""

    def __init__(self, script: Sequence[IssueHistoryRead | BaseException]) -> None:
        self._script = tuple(script)
        self.calls = 0

    def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
        if self.calls >= len(self._script):
            raise AssertionError("unexpected extra history read")
        item = self._script[self.calls]
        self.calls += 1
        if isinstance(item, BaseException):
            raise item
        return item


def make_body(task: dict[str, Any] | None = None) -> bytes:
    """Return a synthetic Issue body carrying ``task`` (default upstream task)."""

    return make_envelope_body(make_task() if task is None else task)


def make_verified_task(
    *,
    task: dict[str, Any] | None = None,
    body: bytes | str | None = None,
    trusted: TrustedConfig | None = None,
    issue_number: int = ISSUE_NUMBER,
) -> VerifiedTask:
    """Build a VerifiedTask from an envelope body and its matching fingerprint."""

    config = trusted if trusted is not None else make_trusted_config()
    body_bytes = bytes(body) if body is not None else make_body(task)
    read = make_read(
        body=body_bytes,
        edits=[("edit-1", timestamp(0.0))],
        issue_number=issue_number,
    )
    return verify_task_from_body(body_bytes, fingerprint_for(read), config)


def make_bundle(
    *,
    task: dict[str, Any] | None = None,
    body: bytes | str | None = None,
    trusted: TrustedConfig | None = None,
    issue_number: int = ISSUE_NUMBER,
    edit_count: int = 2,
) -> tuple[VerifiedTask, HistoryFingerprint]:
    """Return a verified task and a fingerprint bound to the same body bytes."""

    config = trusted if trusted is not None else make_trusted_config()
    body_bytes = bytes(body) if body is not None else make_body(task)
    read = make_edited_read(edit_count, body=body_bytes, issue_number=issue_number)
    fingerprint = fingerprint_for(read)
    return verify_task_from_body(body_bytes, fingerprint, config), fingerprint


def expectation_for(
    read: IssueHistoryRead,
    *,
    known_prefix: Sequence[str] = (),
    node_id: str | None = None,
    repo_full_name: str = REPO_FULL_NAME,
) -> HistoryExpectation:
    return HistoryExpectation(
        repo_full_name=repo_full_name,
        repo_id=read.repo_id,
        issue_number=read.issue_number,
        known_prefix_edit_ids=tuple(known_prefix),
        node_id=node_id,
    )


def fingerprint_for(read: IssueHistoryRead, *, known_prefix: Sequence[str] = ()) -> HistoryFingerprint:
    return read_consensus(
        ScriptedReader([read, read]),
        expectation_for(read, known_prefix=known_prefix),
    )


# ---------------------------------------------------------------------------
# trusted configuration
# ---------------------------------------------------------------------------


def make_trusted_config(
    *,
    repo_full_name: str = REPO_FULL_NAME,
    repo_id: int = REPO_ID,
    upstreams: Sequence[dict[str, Any]] | None = None,
    maintainer_actor_ids: Iterable[int] | None = None,
    scanner: dict[str, Any] | None = None,
    policy_revision: int = POLICY_REVISION,
) -> TrustedConfig:
    data = fixture_json("trusted_config.json")
    upstream_defs = data["upstreams"] if upstreams is None else upstreams
    allowances = tuple(
        UpstreamAllowance(
            repository=item["repository"],
            ref_prefix=item["ref_prefix"],
            shas=frozenset(item["shas"]),
        )
        for item in upstream_defs
    )
    scanner_def = dict(data["scanner"])
    scanner_def.update(scanner or {})
    scanner_identity = ScannerIdentity(
        repo_id=scanner_def["repo_id"],
        workflow_id=scanner_def["workflow_id"],
        workflow_path=scanner_def["workflow_path"],
        workflow_ref=scanner_def["workflow_ref"],
        app_id=scanner_def["app_id"],
        runner_actor_id=scanner_def["runner_actor_id"],
        allowed_events=frozenset(scanner_def["allowed_events"]),
    )
    maintainers = frozenset(
        data["maintainer_actor_ids"] if maintainer_actor_ids is None else maintainer_actor_ids
    )
    return TrustedConfig(
        repo_full_name=repo_full_name,
        repo_id=repo_id,
        upstreams=allowances,
        maintainer_actor_ids=maintainers,
        scanner=scanner_identity,
        policy_revision=policy_revision,
    )


def make_issue_metadata(
    *,
    repo_full_name: str = REPO_FULL_NAME,
    repo_id: int = REPO_ID,
    issue_id: int = ISSUE_DB_ID,
    issue_number: int = ISSUE_NUMBER,
    actor_id: int = MAINTAINER_ACTOR_ID,
    login: str = "maintainer-alice",
    node_id: str = NODE_ID,
    state: str = "open",
    labels: Sequence[str] = (),
) -> IssueMetadata:
    return IssueMetadata(
        repo_full_name=repo_full_name,
        repo_id=repo_id,
        issue_id=issue_id,
        issue_number=issue_number,
        author=ActorIdentity(actor_id=actor_id, login=login),
        node_id=node_id,
        state=state,
        labels=tuple(labels),
    )


# ---------------------------------------------------------------------------
# scanner provenance
# ---------------------------------------------------------------------------


def make_run_evidence(**overrides: Any) -> ScanRunEvidence:
    data = dict(fixture_json("scan_run.json"))
    actor = ActorIdentity(
        actor_id=overrides.pop("actor_actor_id", data.pop("actor_actor_id")),
        login=overrides.pop("actor_login", data.pop("actor_login")),
    )
    data.update(overrides)
    return ScanRunEvidence(actor=actor, **data)


def make_ledger_entry(**overrides: Any) -> ScanLedgerEntry:
    data = dict(fixture_json("scan_ledger.json"))
    body = overrides.pop("body", data.pop("body"))
    data["body_sha256"] = overrides.pop("body_sha256", digest(body))
    data.update(overrides)
    return ScanLedgerEntry(**data)


def make_scanner_record(
    *, ledger: ScanLedgerEntry | None = None, **overrides: Any
) -> ScannerTaskRecord:
    entry = ledger if ledger is not None else make_ledger_entry()
    data: dict[str, Any] = {
        "task_id": entry.task_id,
        "target_repository": entry.target_repository,
        "body_sha256": entry.body_sha256,
        "source_sha": entry.source_sha,
    }
    data.update(overrides)
    return ScannerTaskRecord(**data)


def make_scanner_provenance_for(
    verified: VerifiedTask,
    fingerprint: HistoryFingerprint,
    trusted: TrustedConfig | None = None,
    *,
    run_overrides: dict[str, Any] | None = None,
    ledger_overrides: dict[str, Any] | None = None,
) -> ScannerProvenance:
    """Return ledger-backed provenance bound to this verified task/fingerprint."""

    config = trusted if trusted is not None else make_trusted_config()
    ledger_data: dict[str, Any] = {
        "task_id": verified.task_id,
        "body_sha256": fingerprint.body_sha256,
        "target_issue_number": fingerprint.issue_number,
        "target_repository": verified.repo_full_name,
    }
    ledger_data.update(ledger_overrides or {})
    ledger = make_ledger_entry(**ledger_data)
    run_data: dict[str, Any] = {"issue_number": fingerprint.issue_number}
    run_data.update(run_overrides or {})
    run = make_run_evidence(**run_data)
    record = make_scanner_record(ledger=ledger)
    return validate_scanner_provenance(record, run, ledger, config)


# ---------------------------------------------------------------------------
# manual issues and authorization records
# ---------------------------------------------------------------------------


def make_prepared_manual(
    *,
    issue_meta: IssueMetadata | None = None,
    trusted: TrustedConfig | None = None,
    scope: Sequence[str] = DEFAULT_SCOPE,
    title: object = "Add synthetic endpoint",
    requirements: object = ("Add the endpoint in src/agent_loop/intake/extra.py",),
    acceptance: object = ("Tests cover the endpoint in tests/a02",),
    task_type: str = "feature",
    priority_hint: str = "P2",
):
    """Return a PreparedManualTask for the synthetic maintainer Issue."""

    from agent_loop.intake.normalize import prepare_manual_task

    return prepare_manual_task(
        issue_meta=issue_meta if issue_meta is not None else make_issue_metadata(),
        trusted=trusted if trusted is not None else make_trusted_config(),
        authorization_scope=scope,
        title=title,
        requirements=requirements,
        acceptance=acceptance,
        task_type=task_type,
        priority_hint=priority_hint,
    )


def verify_manual_body(
    body: bytes | str,
    *,
    trusted: TrustedConfig | None = None,
    issue_number: int = ISSUE_NUMBER,
    edit_count: int = 2,
) -> tuple[VerifiedTask, HistoryFingerprint]:
    """Derive a VerifiedTask + matching fingerprint from a rendered body."""

    config = trusted if trusted is not None else make_trusted_config()
    body_bytes = body.encode("utf-8") if isinstance(body, str) else body
    read = make_edited_read(edit_count, body=body_bytes, issue_number=issue_number)
    fingerprint = fingerprint_for(read)
    return verify_task_from_body(body_bytes, fingerprint, config), fingerprint


def make_manual_authorization_record(
    *,
    prepared=None,
    fingerprint: HistoryFingerprint | None = None,
    issue_meta: IssueMetadata | None = None,
    trusted: TrustedConfig | None = None,
    scope: Sequence[str] = DEFAULT_SCOPE,
    actor_id: int = MAINTAINER_ACTOR_ID,
    policy_revision: int | None = None,
    authorization_revision: int = 1,
    issued_at: float = 0.0,
    revoked_at: float | None = None,
    task_id: str | None = None,
    body_sha256: str | None = None,
    edit_ids: Sequence[str] | None = None,
) -> AuthorizationRecord:
    """Approval record for a prepared manual Issue (maintainer task ID)."""

    meta = issue_meta if issue_meta is not None else make_issue_metadata()
    cfg = trusted if trusted is not None else make_trusted_config()
    prepared_obj = prepared if prepared is not None else make_prepared_manual(
        issue_meta=meta, trusted=cfg, scope=scope
    )
    resolved_task_id = task_id if task_id is not None else prepared_obj.task["task_id"]
    default_body = (
        fingerprint.body_sha256 if fingerprint is not None else digest(prepared_obj.body)
    )
    resolved_body = body_sha256 if body_sha256 is not None else default_body
    if edit_ids is not None:
        resolved_edits = tuple(edit_ids)
    elif fingerprint is not None:
        resolved_edits = tuple(fingerprint.edit_ids)
    else:
        resolved_edits = ()
    return AuthorizationRecord(
        repo_id=cfg.repo_id,
        issue_number=meta.issue_number,
        task_id=resolved_task_id,
        body_sha256=resolved_body,
        edit_ids=resolved_edits,
        actor_id=actor_id,
        policy_revision=cfg.policy_revision if policy_revision is None else policy_revision,
        authorization_revision=authorization_revision,
        scope=tuple(scope),
        issued_at=issued_at,
        revoked_at=revoked_at,
    )


def make_authorization_record(
    *,
    fingerprint: HistoryFingerprint | None = None,
    task_id: str | None = None,
    repo_id: int = REPO_ID,
    issue_number: int = ISSUE_NUMBER,
    body_sha256: str | None = None,
    edit_ids: Sequence[str] | None = None,
    actor_id: int = MAINTAINER_ACTOR_ID,
    policy_revision: int = POLICY_REVISION,
    authorization_revision: int = 1,
    scope: Sequence[str] = DEFAULT_SCOPE,
    issued_at: float = 0.0,
    revoked_at: float | None = None,
) -> AuthorizationRecord:
    default_verified, default_bound = make_bundle()
    bound = fingerprint if fingerprint is not None else default_bound
    return AuthorizationRecord(
        repo_id=repo_id,
        issue_number=issue_number,
        task_id=default_verified.task_id if task_id is None else task_id,
        body_sha256=bound.body_sha256 if body_sha256 is None else body_sha256,
        edit_ids=tuple(bound.edit_ids) if edit_ids is None else tuple(edit_ids),
        actor_id=actor_id,
        policy_revision=policy_revision,
        authorization_revision=authorization_revision,
        scope=tuple(scope),
        issued_at=issued_at,
        revoked_at=revoked_at,
    )
