# OpenCode Go provider adapter (A01, mock-first)

Headless adapter kernel for the OpenCode Go inference surface. It is designed
to be reused by A05 (worker) and A07 (quota) and to be driven **only** through
an injected broker transport; it never holds a provider credential.

Status: **mock/offline only**. Every real-environment fact is `UNVERIFIED`
(see `PIN.json` and the BLOCKED list below).

## Modules

| File | Responsibility |
|---|---|
| `errors.py` | Stable `ReasonCode` taxonomy, `ProviderError` hierarchy, sanitized details. |
| `config.py` | `ProviderPin` frozen schema, exact allowlists, bounded limits, strict PIN loading, `require_verified()` / `require_model()`. |
| `PIN.json` | The real (currently `UNVERIFIED`) CLI pin record. No fabricated checksum. |
| `session.py` | `SessionId` validation, injectable `SessionFactory`, `build_headers()` with reserved-header rejection. |
| `transport.py` | `BrokerRequest`/`BrokerResponse`, `Transport` protocol, `BrokerTransport` (origin/TLS/size/deadline/redirect enforcement), `MockTransport`, `is_json_content_type()`, `response_size()`. |
| `contract.py` | Control-plane projection of the caller task before egress: credential-field and capability-token rejection, string-only keys, depth/node/string/byte budgets. |
| `usage.py` | `UsageWindow`/`UsageSnapshot` strict parsing, `QuotaPolicy`, `classify()` table (401/403/429/timeout/5xx/unknown). |
| `result.py` | `TaskResult.parse()` strict machine-output validation (status/summary/files/usage/model/session) with metadata-only `repr`. |
| `client.py` | `OpenCodeGoClient.run_task()`, `Capability` (masked `repr`), control-plane projection, deadline + retry budget, capability-echo rejection. |

`agent_loop.providers.__init__` re-exports the public surface; tests live in
`tests/a01/`.

## Public API (summary)

```python
pin = load_pin(path)                     # or load_default_pin()
pin.require_verified()                   # raises LiveExecutionBlocked while UNVERIFIED
pin.require_model("opencode-go/<id>")    # raises ModelNotAllowed otherwise

client = OpenCodeGoClient(pin, transport, session_factory, clock,
                          policy=QuotaPolicy(), max_transient_attempts=2)
result = client.run_task(payload, session_or_none, capability)
# payload = {"model": "opencode-go/<allowlisted>", "task": <JSON data>}
# result  = TaskResult(status, summary, files_changed, usage, model, session_id)

project_task(task, capability_token=..., max_bytes=...)   # control-plane projection
is_json_content_type("application/json; charset=utf-8")   # exact essence matcher
```

`BrokerTransport(pin, egress, clock=None)` wraps the A04 broker adapter. The
egress contract is
`send(origin, method, path, headers, body, *, connect_timeout_s, deadline) -> (status, headers, body)`:
the adapter binds the pin's `connect_timeout_s` and the absolute `deadline`,
derives the `x-opencode-session` header from the validated `SessionId` at
handoff, and requires the broker to reject/redact its provider credential
before returning any response.

## Key invariants

1. **Fail-closed pin.** `PIN.json` is `UNVERIFIED`; both live entry points
   (`OpenCodeGoClient.run_task`, `BrokerTransport.send`) call
   `require_verified()` before anything else and the packaged pin carries
   `cli_version: null` / `cli_sha256: null` - no invented facts.
2. **No credentials in the adapter.** The broker handoff builds an immutable
   snapshot of the exact fields to be sent: every header **value** (not just
   its name) is revalidated against a bounded allowlist (oversized replacement
   mappings are rejected by `len()`/the first disallowed entry before being
   copied, and overlong raw header names are rejected before lowercasing or
   regex evaluation), the session's underlying string is revalidated, and the
   session header is derived from that validated `SessionId`. The client
   detaches the validated session value once and uses only that detached value
   for token screening, transport and response correlation, so a caller cannot
   mutate the session object after validation. Callers cannot inject the
   session header, `authorization`, `cookie` or transport-control headers. The
   capability token is checked for expiry before every attempt, masked to
   `role=... task=<first 8>`, and rejected in outbound task keys/values, in the
   serialized body (covering decimal-only tokens supplied as JSON integers),
   in the caller-selected session/user-agent, and in the allowlisted model
   value, as well as in provider results (summary, files, model, session_id,
   usage counters and the *rendered* `reset_at` timestamp) and in the rendered
   retry metadata (`retry_at`) before any quota error detail is constructed.
3. **Control-plane projection before serialization.** `project_task()` copies
   caller data into a detached JSON-only tree: credential-shaped field names
   (e.g. `api_key`, `client_secret`, `privateKey`) and the capability token are
   rejected at any depth (keys included), mapping keys must be strings with
   no lone surrogates, and integers are bit-bounded before `str()`. Depth/node/
   string budgets and an **exact compact-ASCII-JSON byte budget** (mirroring
   `ensure_ascii=True` escaping, including the client envelope) are enforced
   before the encoder builds the task fragment; a test spies on `json.dumps`
   to prove the task fragment is never serialized when the envelope budget is
   exceeded. Callers must still apply data minimisation; the projection cannot
   detect an arbitrary secret under a benign field name.
4. **Exact egress allowlist.** Requests are accepted only for an exact
   `https://host[:port]` pin origin, a relative path (never a URL, no dot
   segments, no percent-escapes that could decode to a separator/delimiter -
   including DEL, `?` and `#`) and `GET`/`POST`; request headers are limited to
   the two-header allowlist with a count bound checked before copying;
   responses over the aggregate header+body budget, over the header count
   bound, or with any `3xx` redirect are refused (`REDIRECT_REFUSED`),
   unrelated to whether `Location` is present.
5. **Strict untrusted-data parsing.** Duplicate JSON keys, unknown/missing
   fields, literal `NaN`/`Infinity` *and* exponent-overflow floats (e.g.
   `1e309`, rejected via a finite-checking `parse_float`), BOM/non-UTF-8,
   explicit JSON depth overruns, naive or UTC-overflowing timestamps, oversize
   payloads and ambiguous paths are rejected with stable `ReasonCode`s.
6. **Retry only `TRANSIENT_UPSTREAM`**, within `max_transient_attempts`
   (1..3), never past the run deadline, and with capability expiry rechecked
   before every attempt. The run deadline is the pin-derived
   `now + max_total_s`; the broker transport forwards the **earlier** of the
   caller deadline and its pin-derived deadline. Each attempt reads the clock
   **once** and uses that single timestamp for both the inclusive deadline
   check and the capability check, then checks the inclusive deadline again
   after the transport returns (a late `200` is refused). Clock and capability
   expiry UTC conversions are guarded, and deadline/backoff arithmetic near
   `datetime.max` fails closed (`DEADLINE_EXCEEDED` or an unscheduled
   manual-review quota decision) instead of raising `OverflowError`. `429`,
   timeouts and unknown outcomes are never retried; timeouts map to
   `POSSIBLY_BILLED_TIMEOUT`.
7. **429 bounded/trusted reset.** Only future `Retry-After` (numeric seconds
   or IMF-fixdate HTTP-date) and future usage resets are trusted, producing
   `RATE_LIMITED.retry_at` = latest applicable reset; with no valid candidate
   the adapter asks for a bounded backoff **and**
   `requires_manual_check=True` (with `retry_at=None` when that backoff is not
   representable). HTTP-date values are form-validated and built from their
   **literal** captured four-digit year (no 2000-range year expansion): the
   weekday must be a real abbreviation and agree with the calendar date,
   arithmetic is guarded, and non-future dates are untrusted (numeric `0`
   keeps its explicit "retry now" meaning). Expired resets are never trusted.
   Exhausted usage yields `QUOTA_EXHAUSTED`; missing usage on a `200` is
   surfaced as `UNKNOWN_USAGE` for manual review (under every policy) only
   after the remaining fields pass the same strict result validation and the
   model allowlist; `TaskResult` keeps its strict `usage` requirement. No
   pay-as-you-go fallback. `QuotaPolicy` bounds are checked before float
   conversion, so oversized integers are `CONFIG_INVALID` rather than raw
   `OverflowError`.
8. **Metadata-only `repr`.** `BrokerRequest`, `BrokerResponse`, `TaskResult`
   (including the provider-supplied `model` value) and `Capability` render only
   counts/ids/status: no bodies, header values, summary text, model text,
   session ids, tokens or expiry.
9. **No global state / no sleeping.** Clock, session factory, transport,
   policy and retry budget are injected; tests are deterministic and offline.
   `BrokerTransport`'s injected clock must be in the same time domain as any
   explicit caller deadline.

## Data boundary

Sent to the provider (by the A04 broker, never directly): the allowlisted
model id and the **projected** caller `task` JSON payload (credential-shaped
fields and capability-token echoes already rejected), plus `content-type`,
`user-agent` and a locally generated `x-opencode-session` header. Not sent:
API keys/GitHub tokens (adapter never sees them), environment variables,
capability tokens, repository secrets or host paths. The session header is not
part of the stored request record; it is derived from the validated
`SessionId` immediately before the broker handoff. Provider responses are
treated as untrusted data and strictly parsed; no response text is executed
or used as a command, path policy or authorization decision. The adapter
cannot know the provider credential, so A04 must reject or redact it before
delivering any response; the adapter additionally rejects echoes of the
capability token it does know.

## BLOCKED: real-environment checks (must stay blocked until verified)

- Real `opencode run` headless smoke: OpenCode CLI is **not installed** on the
  target host, so no `cli_version`/SHA-256 can be pinned; there is **no
  owner-authorized Go key**, and Go terms of use / Extra Usage defaults and
  entitlement are **unconfirmed** (ADR-0001 D7). No CLI installation, no real
  network call and no credential is used or fabricated by this package.
- Real usage endpoint semantics: the `{"windows": [...]}` schema is a local
  adapter contract modeled from public documentation only; field names, reset
  semantics and error envelopes have **not** been observed.
- Real inference path (`/inference`), client `User-Agent` and model ids in
  `PIN.json` are placeholders; `PIN.json` says so in its `reason`.
- `test_pin_status.py` records the real smoke as a `unittest.skip` with the
  blocking reason - it is not a PASS.

Enable live execution only after: CLI version + SHA-256 verified, pinned
origin/path/models/usage format observed from the real client, owner approval
and terms confirmation, and A04 broker isolation proven. Until then any live
call fails closed with `PIN_UNVERIFIED`.

## Tests

```
D:\LocalAgentWorkspace\AgentLoop\.venv\Scripts\python.exe run_tests.py tests/a01
```

Stdlib `unittest` only; all tests are offline and deterministic (fake clock,
fake transport, synthetic canary values). Negative cases cover every rejection
path; the real smoke test is skipped and labelled BLOCKED.
