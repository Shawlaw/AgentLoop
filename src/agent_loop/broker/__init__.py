"""Restricted credential broker surface (A04).

The package is the *broker* half of ADR-0001 D1:

* :mod:`agent_loop.broker.policy` - exact origins, routes, models and limits;
* :mod:`agent_loop.broker.wire` - the single path/header grammar plus strict
  response framing validation (singleton headers, strict content-length,
  transfer codings);
* :mod:`agent_loop.broker.jsonstrict` - strict, bounded JSON parsing and the one
  canonical serialisation the broker forwards;
* :mod:`agent_loop.broker.capability` - short-lived role/task/session/revision
  bound capabilities with whole-string id matching, a registry-only
  ``CapabilityRecord`` for audit, budgets sampled inside the budget lock, and a
  non-authorizing correlation id;
* :mod:`agent_loop.broker.egress` - policy-enforcing target validation plus the
  TLS-only production transport (private verifying context, eager connect,
  absolute monotonic deadline, strict response framing) and the explicit
  loopback mock construction path used by tests;
* :mod:`agent_loop.broker.server` - the broker itself (credential injection,
  strict re-parsing, canonical-bytes leak scanning, bounded framing-checked mock
  server, audit events built only from registry records) and the loopback mock
  server used by the integration tests.

No production credential, host key or provider account is used anywhere in this
package.  Real provider egress with a real key is BLOCKED; see ``README.md``.
"""

from __future__ import annotations

from .capability import (
    ALLOWED_ROLES,
    Capability,
    CapabilityIssuer,
    CapabilityRecord,
    MAX_CAPABILITIES,
)
from .egress import (
    DEFAULT_MAX_RESPONSE_BYTES,
    EgressClient,
    EgressConfig,
    EgressResponse,
    EgressTransport,
    HttpEgressClient,
    LOOPBACK_HOST,
    LoopbackMockTransport,
    TLSConnectionTransport,
    TransportAttestation,
    ValidatedTarget,
    is_redirect,
    validate_target,
)
from .errors import BrokerReason, Refused
from .jsonstrict import canonical_json, iter_strings, parse_json
from .policy import (
    ALLOWED_METHODS,
    BrokerPolicy,
    MAX_CAPABILITY_TTL_LIMIT_S,
    MAX_REQUESTS_PER_CAPABILITY_LIMIT,
    MAX_REQUEST_BYTES_LIMIT,
    MAX_REQUEST_TIMEOUT_S,
    MAX_RESPONSE_BYTES_LIMIT,
    RouteRule,
    caller_origin,
    canonical_origin,
)
from .server import (
    Broker,
    BrokerEvent,
    BrokerRequest,
    BrokerResponse,
    CALLER_HEADER_ALLOWLIST,
    InboundProtocolError,
    InboundTimeout,
    MAX_ENVELOPE_BYTES,
    MAX_EVENTS_DEFAULT,
    MIN_SECRET_CHARS,
    MockBrokerServer,
    ProviderCredential,
    RESERVED_BODY_KEYS,
    RESERVED_HEADER_NAMES,
    SAFE_RESPONSE_HEADERS,
    SecretProvider,
    StaticSecretProvider,
    VIOLATION_REASONS,
    read_bounded_body,
)
from .wire import (
    MAX_PATH_CHARS,
    MAX_REQUEST_HEADERS,
    MAX_REQUEST_HEADER_TOTAL_BYTES,
    MAX_RESPONSE_HEADERS,
    TRANSPORT_OWNED_HEADERS,
    ResponseFraming,
    path_segments,
    reject_transport_owned_headers,
    route_matches,
    validate_path,
    validate_request_headers,
    validate_response_framing,
    validate_response_headers,
    validate_route_pattern,
    validate_transport_headers,
)

__all__ = [
    "ALLOWED_METHODS",
    "ALLOWED_ROLES",
    "Broker",
    "BrokerEvent",
    "BrokerPolicy",
    "BrokerReason",
    "BrokerRequest",
    "BrokerResponse",
    "CALLER_HEADER_ALLOWLIST",
    "Capability",
    "CapabilityIssuer",
    "CapabilityRecord",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressConfig",
    "EgressResponse",
    "EgressTransport",
    "HttpEgressClient",
    "InboundProtocolError",
    "InboundTimeout",
    "LOOPBACK_HOST",
    "LoopbackMockTransport",
    "MAX_CAPABILITIES",
    "MAX_CAPABILITY_TTL_LIMIT_S",
    "MAX_ENVELOPE_BYTES",
    "MAX_EVENTS_DEFAULT",
    "MAX_PATH_CHARS",
    "MAX_REQUESTS_PER_CAPABILITY_LIMIT",
    "MAX_REQUEST_BYTES_LIMIT",
    "MAX_REQUEST_HEADERS",
    "MAX_REQUEST_HEADER_TOTAL_BYTES",
    "MAX_REQUEST_TIMEOUT_S",
    "MAX_RESPONSE_BYTES_LIMIT",
    "MAX_RESPONSE_HEADERS",
    "MIN_SECRET_CHARS",
    "MockBrokerServer",
    "ProviderCredential",
    "RESERVED_BODY_KEYS",
    "RESERVED_HEADER_NAMES",
    "Refused",
    "RouteRule",
    "SAFE_RESPONSE_HEADERS",
    "SecretProvider",
    "StaticSecretProvider",
    "TLSConnectionTransport",
    "TRANSPORT_OWNED_HEADERS",
    "TransportAttestation",
    "VIOLATION_REASONS",
    "ValidatedTarget",
    "caller_origin",
    "canonical_json",
    "canonical_origin",
    "is_redirect",
    "iter_strings",
    "parse_json",
    "ResponseFraming",
    "path_segments",
    "read_bounded_body",
    "reject_transport_owned_headers",
    "route_matches",
    "validate_path",
    "validate_request_headers",
    "validate_response_framing",
    "validate_response_headers",
    "validate_route_pattern",
    "validate_target",
    "validate_transport_headers",
]
