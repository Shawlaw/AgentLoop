"""Trusted Issue task intake, authorization and history fingerprints (A02, R3).

This package is the offline-testable core of the control plane's Issue consumer.
It answers three questions and refuses to answer anything else:

1. *What exactly did the maintainer approve?* - the raw body bytes digest plus
   the ordered GraphQL edit IDs (:mod:`agent_loop.intake.envelope`,
   :mod:`agent_loop.intake.fingerprint`).
2. *Who is allowed to approve it, and on whose behalf?* - protected
   configuration anchors, the authoritative Issue author/state metadata and, for
   machine-created tasks, an Issue-bound scan-ledger attestation
   (:mod:`agent_loop.intake.identity`).  The only entry that can return an allow
   is :func:`agent_loop.intake.authorization.authorize`, which consumes an
   opaque :class:`~agent_loop.intake.authorization.VerifiedTask` derived from the
   approved body bytes and reads the protected ledger head itself.
3. *Is that approval still valid right now?* - ledger revision, policy revision,
   body/version equality, path scope and a maximum 60 s freshness window that
   only a proven, timely, same-fingerprint round can extend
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
    VersionBinding,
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
    capability_deadline,
    remaining_from_receiver_start,
    result_is_timely,
    revalidate_due_at,
    run_round,
    window_is_valid,
    window_remaining,
)
from .identity import (
    ActorIdentity,
    AuthorKind,
    AuthorizedAuthor,
    IssueMetadata,
    IssueMetadataReader,
    ScanLedgerEntry,
    ScanRunEvidence,
    ScannerIdentity,
    ScannerProvenance,
    ScannerTaskRecord,
    TrustedConfig,
    UpstreamAllowance,
    authorize_scanner_issue,
    require_scanner_provenance_fields,
    trusted_config_fingerprint,
    validate_issue_author,
    validate_scanner_provenance,
    validate_task_repository,
    validate_upstream,
)
from .normalize import (
    MANUAL_TASK_TYPES,
    PRIORITY_HINTS,
    PreparedManualTask,
    prepare_manual_task,
    render_manual_issue_body,
)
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
    "IssueMetadataReader",
    "ScanLedgerEntry",
    "ScanRunEvidence",
    "ScannerIdentity",
    "ScannerProvenance",
    "ScannerTaskRecord",
    "TrustedConfig",
    "UpstreamAllowance",
    "authorize_scanner_issue",
    "require_scanner_provenance_fields",
    "trusted_config_fingerprint",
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
    "VersionBinding",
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
    "capability_deadline",
    "remaining_from_receiver_start",
    "result_is_timely",
    "revalidate_due_at",
    "run_round",
    "window_is_valid",
    "window_remaining",
    # normalize (preparation only)
    "MANUAL_TASK_TYPES",
    "PRIORITY_HINTS",
    "PreparedManualTask",
    "prepare_manual_task",
    "render_manual_issue_body",
]
