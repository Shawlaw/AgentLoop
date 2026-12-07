# `agent_loop.broker` — restricted credential broker (A04)

This package implements the *broker* half of ADR-0001 D1 as far as it can be
built and proven locally: a narrow egress policy, short-lived capabilities, a
single validated transport and a broker that injects the provider credential
itself. The real deployment boundary (protected supervisor, unix-socket mount,
seccomp, separate UID, real TLS to a real provider with a real key) is BLOCKED;
see the section at the end.

## Trust boundary

- The broker runs in the protected domain and is the only holder of a provider
  credential. The adapter is untrusted: it sends origin, method, path, a
  bounded header subset and a JSON body, and nothing else.
- The broker refuses caller-supplied credentials, then injects its own
  credential into the outgoing provider request only.
- The adapter receives a sanitised, size-checked response; a response that
  echoes the credential is refused.
- The audit log records ids, route, model, status, byte counts and reason
  codes — never a credential, a raw header, a prompt or a response body.
- Capability expiry uses the broker-side trusted clock. The adapter cannot
  supply a timestamp, so it cannot extend a capability's life.

## Modules and public API

| Module | Public surface |
|---|---|
| `errors.py` | `BrokerReason`, `Refused` |
| `policy.py` | `BrokerPolicy`, `RouteRule`, `canonical_origin()`, `ALLOWED_METHODS`, hard ceilings |
| `capability.py` | `Capability`, `CapabilityIssuer` (`issue`/`check`/`consume`/`revoke`/`remaining_requests`), `ALLOWED_ROLES` |
| `egress.py` | `EgressClient` Protocol, `EgressResponse`, `validate_target()`, `validate_path()`, `HttpEgressClient` |
| `server.py` | `Broker`, `BrokerRequest`, `BrokerResponse`, `BrokerEvent`, `SecretProvider`, `StaticSecretProvider`, `ProviderCredential`, `MockBrokerServer`, header/body reserved-key sets |

## Policy invariants

- origins are exact, canonical `https://host[:port]` strings: no `http:`, no
  wildcards, no userinfo, no path/query/fragment, lowercase host;
- routes are `method` + literal-segment path patterns; `*` may stand for one
  whole segment, at most two per pattern, and the first segment must be
  literal, so `/*` (a relay) is refused;
- model allowlist is non-empty and free of wildcards;
- every budget has a floor and a ceiling (`max_requests_per_capability`,
  `max_request_bytes`, `max_response_bytes`, `request_timeout_s`,
  `max_capability_ttl_s`);
- `allow_redirects` must be false and `tls_verify` must be true.

## Capability invariants

- issue requires an allowed role (`worker`/`reviewer`), safe task/session/
  revision identifiers and a TTL within the policy ceiling;
- `check` compares the presented capability against the registry field by
  field (role, task, session, revision, issue/expiry time, budget);
- unknown, revoked, expired, future-issued, tampered and malformed capabilities
  are refused with a stable `CAPABILITY_*` code;
- budget consumption is atomic; concurrent requests cannot overspend;
- the registry is bounded.

## Broker request handling order

`check capability → validate target → validate headers → validate body/model →
consume budget → fetch and inject credential → egress → validate/sanitise
response → audit event`.

A policy violation (`ORIGIN_NOT_ALLOWED`, `ROUTE_NOT_ALLOWED`,
`METHOD_NOT_ALLOWED`, `PATH_INVALID`, `MODEL_NOT_ALLOWED`, `HEADER_NOT_ALLOWED`,
`CALLER_CREDENTIAL_FIELD`, `CREDENTIAL_LEAK_BLOCKED`) revokes the capability, per
ADR-0001 D1 ("越界即撤销"). A transport failure spends the budget because the
provider may have billed the request.

`MockBrokerServer` is a loopback `ThreadingHTTPServer` with one strict JSON
envelope. Unknown fields (including a caller-supplied `now`) are refused with
`400`, policy refusals answer `403` with the reason code, the endpoint is
POST-only, and the broker's own log stream never prints request data.

## What is actually verified vs BLOCKED

Verified here (deterministic, offline, `tests/a04`):

- policy validation and target validation refusals;
- capability expiry, revocation, binding mismatch, TTL ceiling, budget and
  concurrency limits;
- credential injection into the outgoing request only, with the synthetic canary
  absent from adapter-visible responses and audit events;
- caller credential headers and body fields refused;
- redirect, request-size, response-size and credential-echo refusals;
- response header sanitisation (`set-cookie`/`server` dropped);
- integration through the loopback mock server against a loopback mock provider
  (`127.0.0.1`, ephemeral port, stdlib `http.server` only);
- mutation checks: disabling the body/response checks makes the corresponding
  refusal tests fail.

Limits of that evidence:

- the mock provider is reached over plain HTTP through an injected connection
  factory; real TLS handshakes, certificate validation and real provider egress
  are not exercised;
- no real provider account, key or usage/quota endpoint is used anywhere;
- the mock server is HTTP on loopback, not a protected unix socket served by the
  supervisor.

BLOCKED (real deployment, requires owner authorization and a protected runner):

- protected broker supervisor, dedicated go-key custody, unix-socket mount and
  the sandbox/broker UID+namespace separation at runtime;
- real provider HTTPS egress, TLS pinning evidence and real request metering;
- `LiveIsolationAttestation` for the broker domain and the sandbox domain.

The evidence file is `.agent-local/evidence/A04-EVIDENCE.md`.
