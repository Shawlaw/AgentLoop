# agent_loop.intake — trusted Issue task intake (A02, R3)

This package is the offline-testable core of the control plane's Issue consumer:
strict v1 envelope parsing, source-specific task-ID derivation, protected
authorization records, double-read history fingerprints and 30 s/60 s active
freshness. It is deterministic, offline and dependency-injected: no network, no
credentials, no wall clock, no global mutable state. Real GitHub GraphQL
semantics remain BLOCKED (see below).

## Modules

| module | responsibility |
|---|---|
| `errors` | stable `IntakeReason` codes, sanitized `IntakeError`, `LedgerConflict` |
| `strictjson` | strict JSON (UTF-8, duplicate keys, NaN/Inf, depth/node limits, 20-digit integer token bound), canonical bytes and SHA-256 |
| `envelope` | 64 KiB raw body, exactly one v1 envelope (open/close markers, strict ```` ```json ```` fence), duplicate keys, display text |
| `schemas` | checksum-verified frozen schema snapshot (single read per schema, duplicate-manifest rejection), task/state/verdict validation, RFC 3986 and RFC 3339 format checks |
| `taskid` | upstream task-ID (protocol array digest) and maintainer task-ID derivation and verification |
| `identity` | trusted configuration anchors, actor/Issue-author gate, upstream allowlist, scan-run + scan-ledger consistency, unforgeable Issue-bound `ScannerProvenance` |
| `fingerprint` | authoritative double-read history fingerprint, pagination/consistency checks, transient-vs-permanent reader failure classification |
| `authorization` | protected record + append-only CAS ledger, unforgeable `VerifiedTask`, and `authorize` — the only entry that can return an allow |
| `freshness` | tracker-owned 30 s/60 s validity windows, one-round-per-window state machine, capabilities, watchdog |
| `normalize` | **preparation only**: validate a manual request and render the envelope body the maintainer must approve |

## Trust model

* All Issue content, GraphQL results, scan artifacts and paths are **untrusted
  data**. Authorization and policy come only from `TrustedConfig` and the
  protected `AuthorizationLedger`.
* An approval binds repository ID, Issue number, task ID, raw body SHA-256,
  ordered edit IDs, actor, policy revision, revision and path scope.
* The authoritative version is the pair *(body digest, ordered edit IDs)* read
  twice. Body bytes alone are not a version: an edit-and-revert restores the
  digest and must not resurrect an old approval.
* Machine (scanner) provenance is an opaque capability: direct construction,
  copy/deepcopy, pickling and `dataclasses.replace` are rejected, its fields are
  HMAC-bound, and `authorize` re-binds it to the trusted scanner identity, the
  exact Issue, task, repository and body digest. The scanner runner actor may
  not also be a maintainer.
* The execution gate consumes authoritative Issue metadata: the Issue must be
  open, its author must be a trusted maintainer or the trusted scanner actor,
  and the author kind must match the approval kind. A trusted approval on an
  untrusted Issue, a scanner approval on a maintainer Issue and a maintainer
  approval on a scanner Issue are rejected.
* `authorize` reads the protected ledger head itself (no caller-supplied
  revision) and re-checks the verification-time policy fingerprint, so a task
  verified against an earlier allowlist/policy/scanner identity is stale.
* Freshness is established only by `run_round`: double read + current
  authorization + completion on the injected tracker clock inside an exclusive
  60 s deadline. Only explicitly transient read failures (timeout/connection,
  or a reader-declared `EDIT_HISTORY_UNAVAILABLE`) may keep an old window
  unrenewed; permission loss, malformed history and observed drift invalidate
  immediately. Authority-bearing tracker operations never accept a window or a
  timestamp from the caller, and stateless helpers have distinct names
  (`window_is_valid`, `window_remaining`, `capability_deadline`,
  `result_is_timely`).
* Diagnostics are fixed identifiers. Reader and ledger error text is
  translated at the boundary and never appears in an `IntakeError`, a
  `RoundOutcome`, a decision, a `repr` or an audit record.

## Public API (R3)

```python
trusted  = TrustedConfig(...)                 # validated anchors, overlap-free
verified = verify_task_from_body(raw_body, fingerprint, trusted)  # capability
record   = AuthorizationRecord(...)           # approval
ledger.append(record, expected_prev_revision)
decision = authorize(ledger, verified=verified, fingerprint=fingerprint,
                     issue_meta=issue_meta, trusted=trusted, now=monotonic_now,
                     scanner_provenance=provenance_or_none, paths=paths)
outcome  = run_round(tracker, reader=reader, expected=expected, ledger=ledger,
                     verified=verified, issue_meta=issue_meta, trusted=trusted,
                     paths=paths, scanner_provenance=provenance_or_none)
prepared = prepare_manual_task(...)           # preparation only; no authority
body     = render_manual_issue_body(task)     # maintainer posts this
```

Key invariants enforced by tests (482 cases):

* `VerifiedTask`/`ScannerProvenance`/`RoundVerification` cannot be constructed,
  copied, deep-copied, pickled or `dataclasses.replace`-d; field rewrites fail
  attestation/authorization.
* Every path that can return an allow goes through `authorize` →
  `ledger.latest()` (revocation after caching is rejected on the next call).
* `complete_round` is tracker-bound, single-pending-round, single-use, measured
  on the injected clock with an exclusive deadline; cross-tracker replay,
  duplicate consumption, stale tokens and completion at the deadline fail.
* Pagination: each page carries the node identity (typed ints), creation time,
  body digest, edit timing and connection counts; cursors must advance, an
  empty continuation page is rejected, and a deletion flag is mandatory.
* URI values are checked as raw strings before `urlsplit` (controls, spaces,
  non-ASCII) and ports accept ASCII digits only.
* `run_tests.py tests/a02` is the acceptance command.

## Deviations from the brief (documented)

* `authorize(...)` is keyword-only and needs `issue_meta`, `trusted` and `now`;
  there is no public `evaluate(record, verified, fingerprint, now, trusted,
  ledger_head_revision)` anymore — that signature allowed caller-authoritative
  ledger heads and caller-supplied task mappings.
* `FreshnessTracker.complete_round(token, *, fingerprint=None, reader_reads=0,
  decision=None, failure=None, invalidate=None)` replaces the older
  `(token, fingerprint, ok)` form. It is meant to be driven by `run_round`.
* `normalize_manual_issue(...)`/`ManualIssueMeta` were removed: manual flow is
  `prepare_manual_task` (preparation) → maintainer posts `render_manual_issue_body`
  → `verify_task_from_body` + `authorize`. Independent title/requirements
  arguments can never reach the execution gate.
* `read_consensus(..., max_attempts=2)` counts complete double reads; drift is
  rejected immediately (never retried), only transient failures are retried.
* `page_boundary.created_at` is required and `edit_record.deleted` is required.

## BLOCKED (real environment / authorization missing)

* Real GitHub GraphQL edit-history visibility and continuity, created-edit
  alignment, pagination boundary fields and deletion behaviour have not been
  exercised against a live authorized repository; a conservative contract is
  implemented and any deviation is a rejection.
* The authoritative binding "scan run → issue number" in real GitHub (artifact
  provenance) is untested; the contract requires both the protected scan ledger
  and the run evidence to attest the target issue number.
* Issue edit → API visibility latency is not measured.
* Durable/cloud ledger, leases and cross-process clocks (A03/A04) are not
  implemented; `MemoryLedger` is in-memory CAS only.
* No real GitHub/account/model credentials are used anywhere.

## Known limitations / remaining risks

* `VerifiedTask`, `ScannerProvenance` and `RoundVerification` are opaque at the
  Python API level (private constructors, copy/pickle/replace rejection, HMAC
  over the fields) but not a process security boundary: code that imports the
  module's private names can forge values. Real isolation belongs to A04/A05.
* `authorize` still takes `now` as a caller-supplied monotonic value; it can only
  make the issued-at check stricter, and the freshness window is measured by the
  tracker's own clock.
* `prepare_manual_task` scanning of path declarations is intentionally
  conservative: any slash-containing token in title/requirements/acceptance must
  be inside the approved scope. This may reject prose that mentions repository
  paths outside the scope.
* Self-implemented `uri`/`date-time` checkers must be re-validated if jsonschema
  gains official checkers or the dependency set changes.
* Cross-process clock domains for `remaining_from_receiver_start` require A04
  integration testing.
