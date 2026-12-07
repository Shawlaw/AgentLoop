# agent_loop.intake — trusted Issue task intake (A02, R4)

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
| `identity` | trusted configuration anchors, actor/Issue-author gate, upstream allowlist, scan-run + scan-ledger consistency, unforgeable Issue-bound `ScannerProvenance`, `IssueMetadataReader` protocol |
| `fingerprint` | authoritative double-read history fingerprint, active-version comparison, pagination/consistency checks, transient-vs-permanent reader failure classification |
| `authorization` | protected record + append-only CAS ledger, unforgeable `VerifiedTask`, and `authorize` — the only entry that can return an allow |
| `freshness` | tracker-owned 30 s/60 s validity windows; the tracker itself performs the round (double read + same-round Issue metadata + protected authorization) and mints the evidence |
| `normalize` | **preparation only**: validate a manual request, render the envelope body, and prove the rendered body is consumable by the intake parser |

## Trust model

* All Issue content, GraphQL results, scan artifacts and paths are **untrusted
  data**. Authorization and policy come only from `TrustedConfig` and the
  protected `AuthorizationLedger`.
* An approval binds repository ID, Issue number, task ID, raw body SHA-256,
  ordered edit IDs, actor, policy revision, revision and path scope.
* The authoritative version is the pair *(body digest, ordered edit IDs)* read
  twice. Body bytes alone are not a version: an edit-and-revert restores the
  digest and must not resurrect an old approval.
* `VerifiedTask` / `ScannerProvenance` are **exact-type capabilities**: direct
  construction, subclasses, copy/deepcopy, pickling and `dataclasses.replace`
  are rejected, field reads go through module-level code using
  `object.__getattribute__` on the private slots, signatures are format-checked
  (ASCII hex, fixed length) before comparison, values are covered by a
  process-private HMAC, and uninitialised/corrupt instances map to fixed reasons
  (`*_uninitialised` / `*_corrupt`). `ScannerProvenance` also signs the protected configuration
  fingerprint, so provenance minted under an earlier policy/allowlist cannot be
  replayed.
* Machine (scanner) provenance is re-bound by `authorize` to the trusted scanner
  identity, the exact Issue, task, repository, body digest and current protected
  configuration. The scanner runner actor may not also be a maintainer.
* The execution gate consumes authoritative Issue metadata: the Issue must be
  open, its author must be a trusted maintainer or the trusted scanner actor,
  the author kind must match the approval kind, and the metadata must describe
  the same node whose history was fingerprinted (`IssueMetadata.node_id`).
  `IssueMetadata.state` has no default.
* `authorize` resolves and calls the protected ledger head itself (method lookup
  and call are both inside the translation boundary), validates the exact-type
  head's required fields — including raw scope/edit-ID collection shapes and
  integer types before conversion — by reconstructing a trusted record
  (`OverflowError` on oversized timestamps becomes `ledger_record_invalid`),
  translates backend lookup failures and malformed heads to fixed reasons,
  validates the candidate path collection type (explicit empty list/tuple is
  kept; `None`, strings, mappings and other iterables are `SCOPE_DENIED`), and
  re-checks the verification-time policy fingerprint.
* `run_round` resolves `ledger.latest`/`issue_reader.read_issue` once inside
  their translation boundaries: missing methods and attribute-lookup exceptions
  route to the round's invalidation path (clearing the active window) instead of
  escaping with backend text.
* Freshness is established **only inside the tracker's round pipeline**:
  `FreshnessTracker.run_round(reader, expected, ledger, verified, trusted,
  issue_reader, ...)` performs the double read (compared with the active
  window's bound version *and Issue identity* before the second read), fetches
  and validates the current Issue author/state for the same node *in the same
  round* (inside the reader exception boundary), calls `authorize`, and mints
  `RoundVerification` bound to the tracker, round token/generation, fingerprint,
  authorization revision and protected configuration fingerprint. There is no
  public completion API accepting a fingerprint, read count, decision or token.
  Round reservation, completion, restart and authority decisions synchronize on
  the same tracker lock. Injected clock and backend calls run outside the lock.
  A transient history failure can retain an unrenewed window only while its
  policy fingerprint matches the current protected configuration. Permission
  loss, malformed history, observed drift, closed Issue, missing or inconsistent
  metadata and authorization changes invalidate the window.
* Late results are accepted only with the exact `Capability` this tracker
  issued (registry-checked ID, full shape with exact field types validated first
  so bool/float never substitute for ints), from the **current** window's round,
  inside both the capability's own deadline and the current window. After a
  same-revision renewal, results from the previous window's capability are
  rejected; incomplete exact-type instances return false.
* Authority-bearing tracker operations never accept a window or a timestamp
  from the caller. Stateless helpers have distinct names
  (`window_is_valid`, `window_remaining`, `capability_deadline`,
  `result_is_timely`).
* Diagnostics are fixed identifiers. Reader, ledger and Issue-reader error text
  is translated at the boundary and never appears in an `IntakeError`, a
  `RoundOutcome`, a decision, a `repr`, a `require_extended` exception or an
  audit record.

## Public API (R4)

```python
trusted  = TrustedConfig(...)                 # validated anchors, overlap-free
fingerprint = read_consensus(reader, expected) # attested Issue history
verified = verify_task_from_body(raw_body, fingerprint, trusted)  # capability
record   = AuthorizationRecord(...)           # approval
ledger.append(record, expected_prev_revision)
decision = authorize(ledger, verified=verified, fingerprint=fingerprint,
                     issue_meta=issue_meta, trusted=trusted, now=monotonic_now,
                     scanner_provenance=provenance_or_none, paths=paths)
outcome  = run_round(tracker, reader=reader, expected=expected, ledger=ledger,
                     verified=verified, trusted=trusted,
                     issue_reader=issue_reader,
                     paths=paths, scanner_provenance=provenance_or_none)
prepared = prepare_manual_task(...)           # preparation only; no authority
body     = render_manual_issue_body(task)     # maintainer posts this
```

Key invariants enforced by the A02 suite

* `VerifiedTask`/`ScannerProvenance`/`RoundVerification` reject construction,
  subclasses, copying, pickling and replacement; field rewrites fail
  attestation/authorization; uninitialised instances yield fixed reasons.
* `authorize` verifies a process-local attestation over the full history
  fingerprint minted by `read_consensus` before using it to bind approval.
* There is no public round-completion API: renewal requires the tracker's own
  double read + same-round Issue metadata + protected authorization.
* A failed completion clock read invalidates the current reservation and its
  capabilities. Completion from a cancelled round preserves newer state.
* `read_consensus(..., active=VersionBinding(...))` compares every validated
  observation with the active window's version before the second read, so a
  changed first observation is never lost to a later timeout.
* Every path that can return an allow goes through `authorize` →
  `ledger.latest()`; backend failures and malformed records are fixed reasons.
* Issue metadata requires explicit `state` and the fingerprint node ID.
* Pagination: each page carries the node identity (typed ints), creation time,
  body digest, edit timing and connection counts; cursors must advance, an
  empty continuation page is rejected, and a deletion flag is mandatory.
* URI values are checked as raw strings before `urlsplit` and ports accept ASCII
  digits only.
* The public renderer validates the plain `dict` it will serialize (mapping
  proxies are converted first, and conversion failures are translated into a
  fixed intake diagnostic) and proves the output consumable by the intake parser
  (UTF-8, 64 KiB limit, reserved-marker grammar); every successful manual
  preparation therefore round-trips.
* `run_tests.py tests/a02` is the acceptance command.

## Deviations from the brief (documented)

* `authorize(...)` is keyword-only and needs `issue_meta` (including
  `node_id`/`state`), `trusted` and `now`; there is no public
  `evaluate(record, verified, fingerprint, now, trusted, ledger_head_revision)`.
* `FreshnessTracker.complete_round`/`begin_round` were removed: the tracker's
  `run_round` performs the whole round, and the module-level `run_round` is a
  thin delegate.
* `normalize_manual_issue(...)`/`ManualIssueMeta` were removed: the manual flow
  is `prepare_manual_task` (preparation) → maintainer posts
  `render_manual_issue_body` → `verify_task_from_body` + `authorize`.
* `read_consensus(..., max_attempts=2, active=None)` counts complete double
  reads; drift is rejected immediately (never retried); only transient failures
  are retried; `active` binds the comparison to the active window's version and
  Issue identity (node/repository/number).
* `IssueMetadata.state`/`node_id` are required; repository/issue IDs and the
  nested author ID must be exact positive integers (no bool/float coercion) and
  are re-validated inside the reader boundary each round. Window ceilings are
  compared against the same `start + ceiling` expression used to construct the
  window, so fractional clock readings are accepted and expire exclusively.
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

* The exact-type + HMAC capability checks are Python API-level protections (a
  caller that imports private module names could forge values); real isolation
  belongs to A04/A05. Signature formats are checked with full-string matching
  (trailing newline is corrupt, not a mismatch) and missing fields/serialization
  failures map to the fixed corrupt reasons.
* `authorize` still takes `now` as a caller-supplied monotonic value; it can only
  make the issued-at check stricter, and round timing is measured by the
  tracker's own clock.
* Preparation scanning of path declarations is intentionally conservative: any
  slash-containing token in title/requirements/acceptance must be inside the
  approved scope. Reserved-marker text is rejected before publication.
* Self-implemented `uri`/`date-time` checkers must be re-validated if jsonschema
  gains official checkers or the dependency set changes.
* Cross-process clock domains for `remaining_from_receiver_start` require A04
  integration testing.
