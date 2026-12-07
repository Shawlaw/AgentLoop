# `agent_loop.broker` — restricted credential broker (A04)

This package implements the *broker* half of ADR-0001 D1 as far as it can be
built and proven locally: a narrow egress policy, one strict wire grammar, strict
bounded JSON at both boundaries, short-lived capabilities, a TLS-only transport
with a policy-derived budget, and a broker that injects the provider credential
itself. The real deployment boundary (protected supervisor, unix-socket mount,
seccomp, separate UID, real TLS to a real provider with a real key) is BLOCKED;
see the section at the end.

## Trust boundary

- The broker runs in the protected domain and is the only holder of a provider
  credential. The adapter is untrusted: it sends origin, method, path, a bounded
  lowercase header subset and a JSON body, and nothing else.
- The broker refuses caller-supplied credentials, then injects its own
  credential into the outgoing provider request only.
- The adapter receives a sanitised, size-checked, canonicalised response; a
  response that leaks the credential is refused.
- The audit log contains a non-authorizing correlation id, registry-verified
  capability metadata, a policy-controlled route id, the allowlisted model and
  byte counts — never the bearer capability id, the raw caller origin/method/
  path, header values, prompts or bodies.
- Capability expiry uses the broker-side trusted clock; the fresh sample is taken
  again atomically with budget consumption. The adapter cannot supply a
  timestamp, so it cannot extend a capability's life.

## Modules and public API

| Module | Public surface |
|---|---|
| `errors.py` | `BrokerReason`, `Refused` |
| `policy.py` | `BrokerPolicy`, `RouteRule` (`route_id()`), `canonical_origin()`, `caller_origin()`, `ALLOWED_METHODS`, hard ceilings |
| `wire.py` | the single path/header grammar: `validate_path()`, `validate_route_pattern()`, `validate_request_headers()`, `validate_response_headers()`, `validate_transport_headers()`, byte ceilings |
| `jsonstrict.py` | `parse_json()` (duplicate members, non-finite numbers, depth/node/string budgets, recursion caught), `canonical_json()`, `iter_strings()` |
| `capability.py` | `Capability`, `CapabilityIssuer` (`issue`/`check`/`consume`/`revoke`/`remaining_requests`/`correlation_for`/`policy`), `ALLOWED_ROLES` |
| `egress.py` | `EgressClient` Protocol, `EgressConfig`, `EgressResponse`, `ValidatedTarget`, `validate_target()`, `HttpEgressClient`, `TLSConnectionTransport`, `LoopbackPlaintextTransport`, `is_redirect()` |
| `server.py` | `Broker`, `BrokerRequest`, `BrokerResponse`, `BrokerEvent`, `SecretProvider`, `StaticSecretProvider`, `ProviderCredential`, `MockBrokerServer`, header/body reserved-key sets, `VIOLATION_REASONS` |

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
- `check` validates the whole claim (id format, role, identifiers, integer
  types, expiry ordering, budget) **before** any registry lookup or comparison,
  so a malformed or unhashable claim is a stable `CAPABILITY_INVALID`;
- unknown, revoked, expired, future-issued, tampered and malformed capabilities
  are refused with a stable `CAPABILITY_*` code;
- budget consumption re-checks expiry and revocation atomically with the
  supplied (fresh) timestamp; concurrent requests cannot overspend;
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
`HEADER_NOT_ALLOWED`, `HEADER_INVALID`, `HEADER_TOO_LARGE`,
`CALLER_CREDENTIAL_FIELD`, `CREDENTIAL_LEAK_BLOCKED`) revokes the capability
**unconditionally**; there is no construction switch to disable it. A transport
failure spends the budget because the provider may have billed the request.

Construction-time configuration binding: the broker refuses (with
`POLICY_INVALID`) an issuer created under a different policy or an egress client
whose `config()` disagrees with the broker policy, so a more permissive issuer or
transport cannot widen the budget, TTL, timeout or response ceiling.

`MockBrokerServer` is a loopback `ThreadingHTTPServer` with one strict JSON
envelope. The inbound read is bounded with a socket timeout and a byte ceiling;
unknown fields (including a caller-supplied `now`) are refused with `400`; the
trusted clock is sampled only after the body is decoded, and the broker re-checks
expiry at spend time. Policy refusals answer `403` with the reason code, the
endpoint is POST-only, and the broker's log stream never prints request data.

## Transport guarantees

- `HttpEgressClient` derives timeout and response ceiling from the validated
  policy (`EgressConfig.from_policy`); there is no switch that weakens TLS.
- The default `TLSConnectionTransport` always uses `CERT_REQUIRED` +
  `check_hostname`.
- One monotonic deadline covers connection establishment, response headers and
  the whole body read (64 KiB chunks), so incremental progress cannot outlive the
  timeout; expiry maps to `TIMEOUT` and the socket is closed.
- The entire 300-399 class is refused at both the transport and broker
  boundaries; `content-length` and streamed bytes both respect the ceiling.
- The only shipped plaintext transport, `LoopbackPlaintextTransport`, is pinned
  to one explicit `127.0.0.1` host and port and refuses every other target.

## What is actually verified vs BLOCKED

Verified here (deterministic, offline, `tests/a04`):

- policy validation and target/path validation refusals (including encoded
  separators, dot segments, control characters and non-ASCII);
- strict JSON at both boundaries (duplicate members, non-finite numbers, depth,
  node budget, `RecursionError`), canonical bytes forwarded to the provider;
- capability claim validation, expiry, revocation, binding mismatch, TTL ceiling,
  budget and concurrency limits, expiry-during-processing;
- credential injection into the outgoing request only, with the synthetic canary
  absent from adapter-visible responses and audit events, including
  scheme-prefixed and JSON-escaped echoes;
- caller credential headers and body fields refused, with unconditional
  revocation verified per violation class;
- header count/name/value/aggregate limits and stable shape refusals;
- redirect, request-size, response-size and credential-echo refusals;
- response header sanitisation (`set-cookie`/`server` dropped);
- monotonic deadline behaviour with an injected clock and incremental chunks;
- loopback-only test client with proxies and redirects disabled;
- integration through the loopback mock server against a loopback mock provider
  (`127.0.0.1`, ephemeral ports, stdlib `http.server` only);
- mutation checks: disabling the strict parsers/leak checks/mount comparison etc.
  makes the corresponding regression tests fail, and the R2 tests fail against
  the R1 head.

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
