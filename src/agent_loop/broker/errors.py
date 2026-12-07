"""Stable refusal codes for the credential broker (A04).

Threat boundary
---------------
The broker sits in the protected domain and is the only component that holds a
provider credential.  Every refusal carries one of these stable codes; the codes
never embed the credential, a request header value, a prompt or any other
untrusted payload text.  The adapter sees ``Refused.reason`` only.

Codes are part of the audit contract: changing one is an evidence-level change.
"""

from __future__ import annotations

from enum import StrEnum


class BrokerReason(StrEnum):
    """Stable refusal vocabulary shared by policy, capability and broker."""

    # -- trusted configuration / construction ----------------------------
    POLICY_INVALID = "POLICY_INVALID"

    # -- target validation (agent_loop.broker.egress) ---------------------
    ORIGIN_NOT_ALLOWED = "ORIGIN_NOT_ALLOWED"
    HTTPS_REQUIRED = "HTTPS_REQUIRED"
    ROUTE_NOT_ALLOWED = "ROUTE_NOT_ALLOWED"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    PATH_INVALID = "PATH_INVALID"
    MODEL_NOT_ALLOWED = "MODEL_NOT_ALLOWED"
    LOOPBACK_MISMATCH = "LOOPBACK_MISMATCH"

    # -- request shape ----------------------------------------------------
    REQUEST_INVALID = "REQUEST_INVALID"
    REQUEST_TOO_LARGE = "REQUEST_TOO_LARGE"
    HEADER_NOT_ALLOWED = "HEADER_NOT_ALLOWED"
    HEADER_INVALID = "HEADER_INVALID"
    HEADER_TOO_LARGE = "HEADER_TOO_LARGE"
    CALLER_CREDENTIAL_FIELD = "CALLER_CREDENTIAL_FIELD"

    # -- capabilities (agent_loop.broker.capability) ----------------------
    CAPABILITY_INVALID = "CAPABILITY_INVALID"
    CAPABILITY_UNKNOWN = "CAPABILITY_UNKNOWN"
    CAPABILITY_EXPIRED = "CAPABILITY_EXPIRED"
    CAPABILITY_REVOKED = "CAPABILITY_REVOKED"
    CAPABILITY_MISMATCH = "CAPABILITY_MISMATCH"
    CAPABILITY_TTL_INVALID = "CAPABILITY_TTL_INVALID"
    CAPABILITY_BUDGET_EXHAUSTED = "CAPABILITY_BUDGET_EXHAUSTED"
    CAPABILITY_LIMIT_EXCEEDED = "CAPABILITY_LIMIT_EXCEEDED"

    # -- egress / response -------------------------------------------------
    REDIRECT_NOT_ALLOWED = "REDIRECT_NOT_ALLOWED"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    RESPONSE_INVALID = "RESPONSE_INVALID"
    CREDENTIAL_LEAK_BLOCKED = "CREDENTIAL_LEAK_BLOCKED"
    SECRET_UNAVAILABLE = "SECRET_UNAVAILABLE"
    TRANSPORT_ERROR = "TRANSPORT_ERROR"
    TIMEOUT = "TIMEOUT"


class Refused(Exception):
    """Exception carrier for every broker refusal.

    ``reason`` is one of :class:`BrokerReason`; ``detail`` is deterministic and
    non-secret (it may name a route pattern, an allowlisted origin, a header name
    or a byte count, but never a credential value or payload content).
    """

    def __init__(self, reason: BrokerReason, detail: str = "") -> None:
        if not isinstance(reason, BrokerReason):
            raise TypeError("reason must be a BrokerReason")
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.reason.value}: {self.detail}" if self.detail else self.reason.value


__all__ = ["BrokerReason", "Refused"]
