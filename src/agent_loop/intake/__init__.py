"""Trusted Issue task intake, authorization and history fingerprints (A02).

This package is the offline-testable core of the control plane's Issue consumer.
It answers three questions and refuses to answer anything else:

1. *What exactly did the maintainer approve?* - the raw body bytes digest plus
   the ordered GraphQL edit IDs (:mod:`agent_loop.intake.envelope`,
   :mod:`agent_loop.intake.fingerprint`).
2. *Who is allowed to approve it?* - only an immutable actor ID from protected
   configuration, plus a complete scan-ledger provenance match for machine
   created tasks (:mod:`agent_loop.intake.identity`).
3. *Is that approval still valid right now?* - ledger revision, policy revision,
   body/version equality, path scope and a maximum 60 s freshness window that
   only a successful same-fingerprint double read can extend
   (:mod:`agent_loop.intake.authorization`, :mod:`agent_loop.intake.freshness`).

Everything here is deterministic, offline and dependency-injected: no network,
no credentials, no wall clock, no global mutable state.
"""

from __future__ import annotations

from .authorization import (
    AuthorizationDecision,
    AuthorizationLedger,
    AuthorizationRecord,
    LedgerKey,
    MemoryLedger,
    VerifiedTask,
    authorization_key,
    authorize,
    evaluate,
    require_scope,
    scope_covers,
    scope_denial,
    validate_requested_path,
    validate_scope,
    verify_task_from_body,
)
from .envelope import (
    CLOSE_MARKER,
    MAX_BODY_BYTES,
    OPEN_MARKER,
    ParsedEnvelope,
    parse_issue_body,
)
from .errors import IntakeError, IntakeReason, LedgerConflict, sanitize_detail
from .fingerprint import (
    EditRecord,
    HistoryExpectation,
    HistoryFingerprint,
    HistoryReader,
    IssueHistoryRead,
    PageBoundary,
    canonical_timestamp,
    parse_utc_timestamp,
    read_consensus,
)
from .freshness import (
    DEFAULT_MAX_VALIDITY_S,
    DEFAULT_REVALIDATE_AFTER_S,
    MAX_REVALIDATE_AFTER_S,
    MAX_VALIDITY_S,
    AuthorizationWindow,
    Capability,
    FreshnessTracker,
    MonotonicClock,
    RoundOutcome,
    RoundToken,
    RoundVerification,
    Watchdog,
    accept,
    is_valid,
    issue_capability,
    remaining,
    remaining_from_receiver_start,
    revalidate_due_at,
    run_round,
    should_accept_late_result,
)
from .identity import (
    ActorIdentity,
    AuthorKind,
    AuthorizedAuthor,
    IssueMetadata,
    ScanLedgerEntry,
    ScanRunEvidence,
    ScannerIdentity,
    ScannerProvenance,
    ScannerTaskRecord,
    TrustedConfig,
    UpstreamAllowance,
    authorize_scanner_issue,
    validate_issue_author,
    validate_scanner_provenance,
    validate_task_repository,
    validate_upstream,
)
from .normalize import ManualIssueMeta, normalize_manual_issue
from .schemas import (
    ContractSchemas,
    SUPPORTED_SCHEMA_VERSION,
    load_contract_schemas,
    validate_state,
    validate_task,
    validate_verdict,
    verify_contract_integrity,
)
from .strictjson import canonical_json_bytes, loads_strict, sha256_hex
from .taskid import (
    MAINTAINER_SOURCE,
    TASK_ID_PREFIX,
    UPSTREAM_SOURCE,
    compute_maintainer_task_id,
    compute_upstream_task_id,
    expected_upstream_task_id,
    is_task_id,
    parse_event_id,
    validate_ref,
    validate_repository,
    verify_upstream_task_id,
)

__all__ = [
    # errors
    "IntakeError",
    "IntakeReason",
    "LedgerConflict",
    "sanitize_detail",
    # strict json
    "canonical_json_bytes",
    "loads_strict",
    "sha256_hex",
    # envelope
    "CLOSE_MARKER",
    "MAX_BODY_BYTES",
    "OPEN_MARKER",
    "ParsedEnvelope",
    "parse_issue_body",
    # schemas
    "ContractSchemas",
    "SUPPORTED_SCHEMA_VERSION",
    "load_contract_schemas",
    "validate_state",
    "validate_task",
    "validate_verdict",
    "verify_contract_integrity",
    # task ids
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
    # identity
    "ActorIdentity",
    "AuthorKind",
    "AuthorizedAuthor",
    "IssueMetadata",
    "ScanLedgerEntry",
    "ScanRunEvidence",
    "ScannerIdentity",
    "ScannerProvenance",
    "ScannerTaskRecord",
    "TrustedConfig",
    "UpstreamAllowance",
    "authorize_scanner_issue",
    "validate_issue_author",
    "validate_scanner_provenance",
    "validate_task_repository",
    "validate_upstream",
    # fingerprint
    "EditRecord",
    "HistoryExpectation",
    "HistoryFingerprint",
    "HistoryReader",
    "IssueHistoryRead",
    "PageBoundary",
    "canonical_timestamp",
    "parse_utc_timestamp",
    "read_consensus",
    # authorization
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
    # freshness
    "DEFAULT_MAX_VALIDITY_S",
    "DEFAULT_REVALIDATE_AFTER_S",
    "MAX_REVALIDATE_AFTER_S",
    "MAX_VALIDITY_S",
    "AuthorizationWindow",
    "Capability",
    "FreshnessTracker",
    "MonotonicClock",
    "RoundOutcome",
    "RoundToken",
    "RoundVerification",
    "Watchdog",
    "accept",
    "is_valid",
    "issue_capability",
    "remaining",
    "remaining_from_receiver_start",
    "revalidate_due_at",
    "run_round",
    "should_accept_late_result",
    # normalize
    "ManualIssueMeta",
    "normalize_manual_issue",
]
