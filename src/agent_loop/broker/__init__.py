"""Restricted credential broker surface (A04).

The package is the *broker* half of ADR-0001 D1:

* :mod:`agent_loop.broker.policy` - exact origins, routes, models and limits;
* :mod:`agent_loop.broker.wire` - the single path/header grammar shared by route
  definitions, request validation and the transport boundary;
* :mod:`agent_loop.broker.jsonstrict` - strict, bounded JSON parsing and the one
  canonical serialisation the broker forwards;
* :mod:`agent_loop.broker.capability` - short-lived role/task/session/revision
  bound capabilities with budgets, revocation and non-authorizing correlation
  ids;
* :mod:`agent_loop.broker.egress` - target validation plus the TLS transport
  (mandatory certificate/hostname checks, policy-derived budget, monotonic
  deadline) and the loopback-only plaintext transport used by tests;
* :mod:`agent_loop.broker.server` - the broker itself (credential injection,
  strict re-parsing, response sanitisation, bounded audit events) and the
  loopback mock server used by the integration tests.

No production credential, host key or provider account is used anywhere in this
package.  Real provider egress with a real key is BLOCKED; see ``README.md``.
"""

from __future__ import annotations

from .capability import ALLOWED_ROLES, Capability, CapabilityIssuer, MAX_CAPABILITIES
from .egress import (
    DEFAULT_MAX_RESPONSE_BYTES,
    EgressClient,
    EgressConfig,
    EgressResponse,
    EgressTransport,
    HttpEgressClient,
    LOOPBACK_HOST,
    LoopbackPlaintextTransport,
    TLSConnectionTransport,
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
)
from .wire import (
    MAX_PATH_CHARS,
    MAX_REQUEST_HEADERS,
    MAX_REQUEST_HEADER_TOTAL_BYTES,
    MAX_RESPONSE_HEADERS,
    path_segments,
    route_matches,
    validate_path,
    validate_request_headers,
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
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressConfig",
    "EgressResponse",
    "EgressTransport",
    "HttpEgressClient",
    "LOOPBACK_HOST",
    "LoopbackPlaintextTransport",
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
    "VIOLATION_REASONS",
    "ValidatedTarget",
    "caller_origin",
    "canonical_json",
    "canonical_origin",
    "is_redirect",
    "iter_strings",
    "parse_json",
    "path_segments",
    "route_matches",
    "validate_path",
    "validate_request_headers",
    "validate_response_headers",
    "validate_route_pattern",
    "validate_target",
    "validate_transport_headers",
]
