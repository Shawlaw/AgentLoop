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
| `transport.py` | `BrokerRequest`/`BrokerResponse`, `Transport` protocol, `BrokerTransport` (origin/TLS/size/redirect enforcement), `MockTransport`. |
| `usage.py` | `UsageWindow`/`UsageSnapshot` strict parsing, `QuotaPolicy`, `classify()` table (401/403/429/timeout/5xx/unknown). |
| `result.py` | `TaskResult.parse()` strict machine-output validation (status/summary/files/usage/model/session). |
| `client.py` | `OpenCodeGoClient.run_task()`, `Capability`, retry budget, sanitized `repr`/masking. |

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
```

`BrokerTransport(pin, egress)` wraps the A04 broker adapter with the minimal
`send(origin, method, path, headers, body) -> (status, headers, body)` surface.

## Key invariants

1. **Fail-closed pin.** `PIN.json` is `UNVERIFIED`; both live entry points
   (`OpenCodeGoClient.run_task`, `BrokerTransport.send`) call
   `require_verified()` before anything else and the packaged pin carries
   `cli_version: null` / `cli_sha256: null` - no invented facts.
2. **No credentials in the adapter.** Callers cannot inject `authorization`,
   `cookie`, the session header or transport-control headers; the capability
   token is checked for expiry and masked to `role=... task=<first 8>` only.
   The request body contains only `model` + caller-supplied `task` JSON.
3. **Exact egress allowlist.** Requests are accepted only for an exact
   `https://host[:port]` pin origin, a relative path (never a URL) and
   `GET`/`POST`; responses over the size cap or with any `3xx` redirect are
   refused (`REDIRECT_REFUSED`), unrelated to whether `Location` is present.
4. **Strict untrusted-data parsing.** Duplicate JSON keys, unknown/missing
   fields, non-finite numbers, BOM/non-UTF-8, naive timestamps, oversize
   payloads and ambiguous paths are rejected with stable `ReasonCode`s.
5. **Retry only `TRANSIENT_UPSTREAM`**, within `max_transient_attempts`
   (1..3). `429`, timeouts and unknown outcomes are never retried; timeouts
   map to `POSSIBLY_BILLED_TIMEOUT`.
6. **429 bounded/trusted reset.** `Retry-After` (seconds or HTTP-date) and
   trusted usage resets produce `RATE_LIMITED.retry_at` = latest applicable
   reset; without a trusted reset the adapter asks for a bounded backoff
   **and** `requires_manual_check=True`. Exhausted usage yields
   `QUOTA_EXHAUSTED`. There is no pay-as-you-go fallback.
7. **No global state / no sleeping.** Clock, session factory, transport,
   policy and retry budget are injected; tests are deterministic and offline.

## Data boundary

Sent to the provider (by the A04 broker, never directly): the allowlisted
model id and the caller's `task` JSON payload, plus `content-type`,
`user-agent` and a locally generated `x-opencode-session` header. Not sent:
API keys/GitHub tokens (adapter never sees them), environment variables,
capability tokens, repository secrets or host paths. Provider responses are
treated as untrusted data and strictly parsed; no response text is executed
or used as a command, path policy or authorization decision.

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
