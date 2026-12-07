"""Restricted credential broker surface (A04).

The package is the *broker* half of ADR-0001 D1:

* :mod:`agent_loop.broker.policy` - exact origins, routes, models and limits;
* :mod:`agent_loop.broker.capability` - short-lived role/task/session/revision
  bound capabilities with budgets and revocation;
* :mod:`agent_loop.broker.egress` - target validation plus the single validated
  ``https`` transport (no redirects, response ceiling, TLS verification);
* :mod:`agent_loop.broker.server` - the broker itself (credential injection,
  response sanitisation, audit events) and the loopback mock server used by the
  integration tests.

No production credential, host key or provider account is used anywhere in this
package.  Real provider egress with a real key is BLOCKED; see ``README.md``.
"""

from __future__ import annotations

from .capability import ALLOWED_ROLES, Capability, CapabilityIssuer, MAX_CAPABILITIES
from .egress import (
    ConnectionFactory,
    DEFAULT_MAX_RESPONSE_BYTES,
    EgressClient,
    EgressResponse,
    HttpEgressClient,
    REDIRECT_STATUSES,
    validate_path,
    validate_target,
)
from .errors import BrokerReason, Refused
from .policy import (
    ALLOWED_METHODS,
    BrokerPolicy,
    MAX_CAPABILITY_TTL_LIMIT_S,
    MAX_REQUESTS_PER_CAPABILITY_LIMIT,
    MAX_REQUEST_BYTES_LIMIT,
    MAX_REQUEST_TIMEOUT_S,
    MAX_RESPONSE_BYTES_LIMIT,
    RouteRule,
    canonical_origin,
)
from .server import (
    Broker,
    BrokerEvent,
    BrokerRequest,
    BrokerResponse,
    CALLER_HEADER_ALLOWLIST,
    MAX_ENVELOPE_BYTES,
    MockBrokerServer,
    ProviderCredential,
    RESERVED_BODY_KEYS,
    RESERVED_HEADER_NAMES,
    SAFE_RESPONSE_HEADERS,
    SecretProvider,
    StaticSecretProvider,
    VIOLATION_REASONS,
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
    "ConnectionFactory",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressResponse",
    "HttpEgressClient",
    "MAX_CAPABILITIES",
    "MAX_CAPABILITY_TTL_LIMIT_S",
    "MAX_ENVELOPE_BYTES",
    "MAX_REQUESTS_PER_CAPABILITY_LIMIT",
    "MAX_REQUEST_BYTES_LIMIT",
    "MAX_REQUEST_TIMEOUT_S",
    "MAX_RESPONSE_BYTES_LIMIT",
    "MockBrokerServer",
    "ProviderCredential",
    "REDIRECT_STATUSES",
    "RESERVED_BODY_KEYS",
    "RESERVED_HEADER_NAMES",
    "Refused",
    "RouteRule",
    "SAFE_RESPONSE_HEADERS",
    "SecretProvider",
    "StaticSecretProvider",
    "VIOLATION_REASONS",
    "canonical_origin",
    "validate_path",
    "validate_target",
]
