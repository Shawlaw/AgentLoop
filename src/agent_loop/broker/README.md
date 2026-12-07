# `agent_loop.broker` — restricted credential broker (A04)

This package implements the *broker* half of ADR-0001 D1 as far as it can be
built and proven locally: a narrow egress policy, one strict wire grammar with
strict response framing, strict bounded JSON at both boundaries, short-lived
capabilities matched by whole-string format checks, a TLS-only transport whose
verifying context is private and re-asserted before every connect, and a broker
that injects the provider credential itself. The real deployment boundary
(protected supervisor, unix-socket mount, seccomp, separate UID, real TLS to a
real provider with a real key) is BLOCKED; see the section at the end.

## Trust boundary

- The broker runs in the protected domain and is the only holder of a provider
  credential. The adapter is untrusted: it sends origin, method, path, a bounded
  lowercase header subset and a JSON body, and nothing else.
- The broker refuses caller-supplied credentials, then injects its own
  credential into the outgoing provider request only.
- The adapter receives a sanitised, size-checked, canonicalised response; a
  response that leaks the credential is refused.
- The audit log contains a non-authorizing correlation id and capability
  metadata taken **only** from the issuer registry record, plus a
  policy-controlled route id, the allowlisted model and byte counts — never the
  bearer capability id, any caller-supplied claim field (even on a tampered or
  unknown claim, and including refusals), the raw caller origin/method/path,
  header values, prompts or bodies.
- Capability expiry uses the broker-side trusted clock; the fresh sample is taken
  **inside** the budget lock and re-checked atomically with budget consumption.
  The adapter cannot supply a timestamp (the mock envelope has no `now` field),
  so it cannot extend a capability's life.

## Modules and public API

| Module | Public surface |
|---|---|
| `errors.py` | `BrokerReason`, `Refused` |
| `policy.py` | `BrokerPolicy`, `RouteRule` (`route_id()`), `canonical_origin()`, `caller_origin()`, `ALLOWED_METHODS`, hard ceilings |
| `wire.py` | the single path/header grammar: `validate_path()`, `validate_route_pattern()`, `validate_request_headers()`, `validate_response_headers()`, `ResponseFraming` + `validate_response_framing()` (one authoritative classification: singleton headers, strict `Content-Length`, exact `chunked` coding), `reject_transport_owned_headers()`, `validate_transport_headers()` (case-insensitive duplicate refusal), byte ceilings |
| `jsonstrict.py` | `parse_json()` (duplicate members, non-finite numbers, depth/node/string budgets, per-field string budget, recursion caught), `canonical_json()`, `iter_strings()` |
| `capability.py` | `Capability`, `CapabilityRecord`, `CapabilityIssuer` (`issue`/`check`/`consume`/`record_for`/`revoke`/`remaining_requests`/`correlation_for`/`policy`), `ALLOWED_ROLES` |
| `egress.py` | `EgressClient` Protocol, `EgressConfig`, `EgressResponse`, `TransportAttestation`, `ValidatedTarget`, `validate_target()`, `HttpEgressClient` (production TLS-only, `for_mock()` test path), `TLSConnectionTransport` (internal verifying, key-log-free context, no external factory), `LoopbackMockTransport`, per-send `_Cancellation`, authoritative single-read `_ChunkedBodyReader` with trailer grammar, `is_redirect()` |
| `server.py` | `Broker`, `BrokerRequest`, `BrokerResponse`, `BrokerEvent`, `SecretProvider`, `StaticSecretProvider`, `ProviderCredential`, `MockBrokerServer`, `read_bounded_body()`, `InboundTimeout`/`InboundProtocolError`, header/body reserved-key sets, `VIOLATION_REASONS` |

## Policy invariants

- origins are exact, canonical `https://host[:port]` strings on both sides:
  trusted configuration refuses `http:`/wildcards/userinfo/paths, while a caller
  origin can only fail with caller-facing reasons (`HTTPS_REQUIRED`,
  `ORIGIN_NOT_ALLOWED`) — never `POLICY_INVALID`;
- routes use the same strict grammar as request paths; `*` may stand for one
  whole segment, at most two per pattern, and the first segment must be literal,
  so `/*` (a relay) is refused; percent-encoding is refused outright (no
  ambiguous decoding of separators or dot segments);
- model allowlist is non-empty and free of wildcards;
- every budget has a floor and a ceiling (`max_requests_per_capability`,
  `max_request_bytes`, `max_response_bytes`, `request_timeout_s`,
  `max_capability_ttl_s`);
- `allow_redirects` must be false and `tls_verify` must be true.

## Capability invariants

- issue requires an allowed role (`worker`/`reviewer`), safe task/session/
  revision identifiers and a TTL within the policy ceiling;
- every format check is a **whole-string** match (`fullmatch`), so `cap_<hex32>\n`
  or `corr_<hex32>\n` is refused: a regex `$` anchor would accept a trailing
  newline, and the id/correlation id are compared in full;
- `check` validates the whole claim (id format, role, identifiers, integer
  types, expiry ordering, budget) **before** any registry lookup or comparison,
  so a malformed or unhashable claim is a stable `CAPABILITY_INVALID`;
- `check` returns a `CapabilityRecord` (registry capability + correlation id);
  `record_for()` is the audit-only registry lookup and returns `None` for
  unknown/malformed ids — audit code never copies claim fields;
- unknown, revoked, expired, future-issued, tampered and malformed capabilities
  are refused with a stable `CAPABILITY_*` code, including the trailing-newline
  variants of the id and of every metadata field;
- budget consumption samples the trusted clock **inside** the lock, combines it
  with the caller's `now` by taking the later value, and re-checks expiry and
  revocation atomically with the spend; concurrent requests cannot overspend and
  a spend that waited for the lock cannot use a stale timestamp;
- every capability has a separate non-authorizing correlation id used in audit
  events; the registry is bounded.

## Broker request handling order

`request shape → check capability → validate target (canonical path) → validate
headers → strict-parse body, reject credential fields, check model, canonicalise
→ fresh-clock budget/expiry consumption → fetch and inject credential → egress
(canonical body, validated path) → strict-parse response, canonicalise, leak-scan
→ sanitise headers → audited result`.

A caller policy violation (`ORIGIN_NOT_ALLOWED`, `HTTPS_REQUIRED`,
`ROUTE_NOT_ALLOWED`, `METHOD_NOT_ALLOWED`, `PATH_INVALID`, `MODEL_NOT_ALLOWED`,
`HEADER_NOT_ALLOWED`, `HEADER_INVALID`, `HEADER_TOO_LARGE`, `REQUEST_TOO_LARGE`,
`CALLER_CREDENTIAL_FIELD`, `CREDENTIAL_LEAK_BLOCKED`) revokes the capability
**unconditionally**; there is no construction switch to disable it. A transport
failure spends the budget because the provider may have billed the request.

Construction-time configuration binding: the broker refuses (with
`POLICY_INVALID`) an issuer created under a different policy, an egress client
whose `config()` disagrees with the broker policy, an egress client with a
missing/non-callable/unknown `mode()`, a missing or malformed
`transport_attestation()`, a TLS mode that does not attest a verified,
internally owned context, a mock attestation that claims TLS, or a non-TLS
egress client without the explicit test-only `allow_mock_egress=True` opt-in.
There is no "assume TLS" default: a client that merely exposes `config()` and
`send()` is refused, so a more permissive issuer or transport cannot widen the
budget, TTL, timeout or response ceiling and cannot silently downgrade to
plaintext in production wiring.

`MockBrokerServer` is a loopback `ThreadingHTTPServer` with one strict JSON
envelope. Inbound framing is validated before the decoder runs: parser defects are
refused (the stdlib parser can omit a malformed header line from its parsed
list), exactly one strict `Content-Length`, exactly one JSON `Content-Type`, and
any `Transfer-Encoding` is refused; malformed framing answers `400`/`415` and
closes the connection. The inbound read is bounded by one **absolute monotonic
deadline** and reads through `read1`, so a single buffered operation returns
after one underlying socket read and the deadline is re-checked between reads;
unknown fields (including a caller-supplied `now`) are refused with `400`. The
envelope's `body_b64` is bounded by the policy's `max_request_bytes` (not a
generic JSON string ceiling) on both the encoded allocation and the decoded
length; because a policy-size refusal must still apply the broker's revocation
rule, the claim is authenticated **before** the size refusal: an
authenticated capability that overflows by even one byte is revoked and audited,
then the endpoint answers `413`, and a follow-up request returns
`CAPABILITY_REVOKED`. The trusted clock is sampled
only after the body is decoded and re-sampled inside the budget lock. Policy
refusals answer `403` with the reason code, the endpoint is POST-only, and the
broker's log stream never prints request data.

## Transport guarantees

- `HttpEgressClient` holds its validated policy and enforces the exact target, the
  caller header grammar and the request byte ceiling **itself** before opening a
  connection; it does not rely on the broker having validated first. It derives
  timeout and response ceiling from the policy (`EgressConfig.from_policy`).
- The production client is TLS-only: `HttpEgressClient(policy)` constructs a
  `TLSConnectionTransport`, accepts no transport injection, and reports an
  explicit `TransportAttestation(mode="tls", tls_verified=True,
  context_owned=True)`. The `SSLContext` is created and owned internally (no
  factory parameter, `ssl_snapshot()` exposes facts, not the object);
  verification is asserted at construction and again immediately before every
  connect, and the connection receives exactly that re-validated object. An
  external alias obtained by replacing the stdlib factory can only weaken
  itself; the next open refuses `POLICY_INVALID`.
- Plaintext egress exists only through the explicit mock construction path
  (`HttpEgressClient.for_mock(policy, transport=LoopbackMockTransport(...))`);
  `LoopbackMockTransport` pins the real socket to one `127.0.0.1` host and port
  and refuses every other target.
- Cancellation is **per send**: each transport call receives its own
  cancellation handle, which owns exactly the connection that call registered.
  Overlapping sends can never close each other's connection, and a connection
  published by a worker after its caller timed out is closed by that worker
  instead of being used.
- One absolute monotonic deadline is enforced *inside* each blocking phase:
  connection establishment (DNS, TCP, TLS handshake), the request write and
  response-header parsing run under a per-phase watchdog that fires only that
  send's cancellation, while counted and chunked bodies read through `read1`
  (one underlying socket read per call) with a per-read socket timeout derived
  from the same deadline and a deadline check between every read. The deadline
  is checked again after the final empty read; open/connect failures are
  normalised to `TIMEOUT`/`TRANSPORT_ERROR` and the connection/socket is always
  closed.
- The client context is built without `ssl.create_default_context` (which would
  honour `SSLKEYLOGFILE` and write TLS session keys while certificate checks
  still pass); key logging is forced off at construction and rejected again at
  every open (construction and a later context change are both covered).
- Provider header parser defects are rejected with `RESPONSE_INVALID` before
  framing classification, so a malformed header line cannot hide later framing
  fields from singleton/conflict checks.
- Refusals are sanitised: parser and transport exceptions are mapped to stable
  reasons outside their `except` blocks, so raw provider/parser text is not
  retained in `__cause__`, `__context__` or the formatted traceback.
- Provider framing is classified exactly once (`ResponseFraming`) and enforced by
  the body reader: duplicate singleton headers, conflicting
  `Content-Length`/`Transfer-Encoding`, malformed `Content-Length`, any transfer
  coding that is not exactly `chunked`, missing framing, premature EOF,
  truncated chunk terminators, missing trailer blank lines and
  declared/received length mismatches are refused. Chunked bodies are parsed by
  this module, not delegated to the stdlib trailer reader; chunk extensions are
  rejected, trailer fields are grammar-checked and framing/routing trailer fields
  are refused.
- The entire 300-399 class is refused at both the transport and broker
  boundaries; `content-length` and streamed bytes both respect the ceiling.
- The broker and transport scan every adapter-visible artefact for the
  credential: the raw provider bytes, decoded JSON strings, provider headers, and
  the exact canonical bytes handed to the adapter; the wire form is never
  trimmed before scanning. A leading/trailing-whitespace credential is rejected
  at construction instead of being silently normalised.

## What is actually verified vs BLOCKED

Verified here (deterministic, offline, `tests/a04`):

- policy validation and target/path validation refusals (including encoded
  separators, dot segments, control characters and non-ASCII);
- strict JSON at both boundaries (duplicate members, non-finite numbers, depth,
  node budget, `RecursionError`), canonical bytes forwarded to the provider;
- capability claim validation, expiry, revocation, binding mismatch, TTL ceiling,
  budget and concurrency limits, expiry-during-processing, and expiry sampled
  inside the budget lock while the spend waits;
- whole-string id/correlation matching (trailing-newline claims and malformed
  registry ids refused);
- audit integrity: tampered-claim, unknown-id and policy-refusal events contain
  only registry metadata and policy-controlled fields (no claim field, bearer id
  or raw caller value);
- credential injection into the outgoing request only, with the synthetic canary
  absent from adapter-visible responses and audit events, including
  scheme-prefixed, JSON-escaped and nested echoes; the scanner covers raw bytes,
  decoded strings, provider headers and the exact canonical response bytes;
- caller credential headers and body fields refused, with unconditional
  revocation verified per violation class (including `REQUEST_TOO_LARGE`);
- header count/name/value/aggregate limits and stable shape refusals;
- provider response framing against raw socket bytes: duplicate singleton
  headers, conflicting/malformed `Content-Length`, unsupported
  `Transfer-Encoding`, missing framing, premature EOF, length mismatch, plus a
  valid chunked response;
- the client enforces target/route/method/path/request-size/header grammar,
  rejects `Host`/`Content-Length`/`Transfer-Encoding`/connection-level names and
  case-insensitive duplicates, and opens zero connections on any refusal;
- TLS wiring: explicit transport attestation required by the broker, permissive
  contexts refused, context handed to the connection is verifying, verification
  re-asserted at every open, a retained context alias cannot weaken a later
  connect, and mock egress requires an explicit broker opt-in;
- deadline phases that remain pending at expiry (connect and header parse) time
  out, cancel that send's connection and close it; overlapping sends cancel only
  their own connection; a value published after the caller timed out is disposed;
- body reads (counted and chunked) are checked after each underlying read, and a
  body that completes in time but whose final empty read crosses the deadline is
  refused;
- environment-driven TLS key logging is disabled and a later key-log change is
  rejected before any connection;
- provider header parser defects, forbidden/malformed trailer fields and chunk
  extensions are refused;
- refusals retain no raw parser/provider text in their exception chain (verified
  by formatted traceback, `__cause__`, `__context__`, `str` and `repr`);
- authoritative chunked framing: whitespace-padded `Transfer-Encoding` refused,
  truncated chunk terminator/trailer refused, trailer headers accepted;
- broker boundary declared-vs-actual `Content-Length` mismatch refused in both
  directions;
- an authenticated capability that overflows the policy body limit by one byte is
  revoked and audited by the mock endpoint, encoded and decoded checks included;
- redirect, request-size, response-size and credential-echo refusals;
- response header sanitisation (`set-cookie`/`server` dropped);
- monotonic deadline behaviour with an injected clock and incremental chunks,
  including a deadline reached during connect and after the final empty read;
- mock-server inbound framing (duplicate/invalid `Content-Length`,
  `Transfer-Encoding`, missing/non-JSON `Content-Type`) and the absolute inbound
  deadline, both verified against raw socket bytes;
- envelope `body_b64` bounded by the policy request limit: a large permitted body
  is accepted and one byte past the limit is refused with `413`;
- loopback-only test client with proxies and redirects disabled; a malformed
  authority is rejected before any opener/connection is used;
- integration through the loopback mock server against a loopback mock provider
  (`127.0.0.1`, ephemeral ports, stdlib `http.server` only);
- mutation checks: disabling the strict parsers/leak checks/mount comparison/
  registry-metadata audit/response framing/inbound deadline/clock-in-lock/
  whole-string matching/fragment redaction/action validation etc. makes the
  corresponding regression tests fail, and the R2 tests fail against the R1 head.

Limits of that evidence:

- the mock provider is reached over plain HTTP through the loopback-only
  transport; real TLS handshakes and certificate validation are not exercised
  (the verification settings are asserted directly);
- no real provider account, key, usage or quota endpoint is used anywhere;
- the mock server is HTTP on loopback, not a protected unix socket served by the
  supervisor.

BLOCKED (real deployment, requires owner authorization and a protected runner):

- protected broker supervisor, dedicated go-key custody, unix-socket mount and
  the sandbox/broker UID+namespace separation at runtime;
- real provider HTTPS egress, TLS pinning evidence and real request metering;
- `LiveIsolationAttestation` for the broker domain and the sandbox domain.

The evidence file is `.agent-local/evidence/A04-EVIDENCE.md`.
