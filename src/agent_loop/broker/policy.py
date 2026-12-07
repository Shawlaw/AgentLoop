"""Broker egress policy: fixed origins, routes, models and hard limits (A04).

Threat boundary
---------------
A :class:`BrokerPolicy` is trusted control-plane configuration.  The adapter,
the candidate and anything derived from Issue text, diffs or model output are
untrusted data and can never contribute to it.  The policy is deliberately
narrow so the broker cannot be turned into a general relay:

* ``allowed_origins`` are exact ``https://host[:port]`` origins.  No ``http:``,
  no wildcards, no userinfo, no paths - a caller cannot widen the destination;
* ``allowed_routes`` are explicit method plus path patterns using the same
  strict grammar as request paths (see :mod:`agent_loop.broker.wire`).  A ``*``
  may only stand for one whole path segment, at most two per pattern, and the
  first segment must be literal, so ``/*`` (a relay) is rejected;
* ``model_allowlist`` is non-empty and pattern-free; unknown models are refused;
* every byte, request, timeout and capability-TTL budget has both a floor and a
  ceiling, so an oversized or unbounded configuration is rejected;
* redirects must stay disabled and TLS verification must stay enabled.

:meth:`BrokerPolicy.validate` is fail-closed and called by the broker on
construction; it never falls back to defaults.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import BrokerReason, Refused
from .wire import route_matches, validate_route_pattern

#: Only these HTTP methods may ever be tunnelled.
ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "POST"})

#: Hard configuration ceilings.  A policy above them is rejected outright.
MAX_REQUESTS_PER_CAPABILITY_LIMIT = 10_000
MAX_REQUEST_BYTES_LIMIT = 1 << 20
MAX_RESPONSE_BYTES_LIMIT = 8 << 20
MAX_REQUEST_TIMEOUT_S = 120
MAX_CAPABILITY_TTL_LIMIT_S = 3600

MAX_WILDCARD_SEGMENTS = 2

_MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{1,127}")


@dataclass(frozen=True, slots=True)
class RouteRule:
    """One allowed ``method`` + ``path_pattern`` pair.

    A pattern packs at most two single-segment wildcards, e.g.
    ``/v1/tasks/*/status``.  The wildcard never crosses a ``/``.
    """

    method: str
    path_pattern: str

    def matches(self, method: str, path: str) -> bool:
        if method != self.method:
            return False
        return self.path_matches(path)

    def path_matches(self, path: str) -> bool:
        """True when a validated ``path`` matches, ignoring the method."""

        return route_matches(self.path_pattern, path)

    def route_id(self) -> str:
        """Stable, policy-controlled identifier for audit records."""

        return f"{self.method} {self.path_pattern}"

    def validate(self) -> None:
        """Raise :class:`Refused` unless the rule is a narrow, safe pattern."""

        if not isinstance(self.method, str):
            raise Refused(BrokerReason.POLICY_INVALID, "route method must be a str")
        if self.method not in ALLOWED_METHODS:
            raise Refused(
                BrokerReason.POLICY_INVALID,
                f"route method {self.method!r} is not one of {sorted(ALLOWED_METHODS)}",
            )
        validate_route_pattern(self.path_pattern)
        segments = self.path_pattern.split("/")[1:]
        if segments[0] == "*":
            raise Refused(
                BrokerReason.POLICY_INVALID,
                "route pattern must start with a literal segment (no relay wildcard)",
            )
        wildcards = sum(1 for segment in segments if segment == "*")
        if wildcards > MAX_WILDCARD_SEGMENTS:
            raise Refused(
                BrokerReason.POLICY_INVALID,
                f"route pattern has more than {MAX_WILDCARD_SEGMENTS} wildcard segments",
            )


def canonical_origin(origin: str) -> str:
    """Return ``origin`` in canonical ``https://host[:port]`` form or refuse.

    Used for trusted policy configuration.  Refuses anything that is not exactly
    one https origin: other schemes, wildcards, userinfo, paths, queries,
    fragments, IPv6 literals, uppercase hosts and non-canonical spellings.
    """

    if not isinstance(origin, str) or not origin:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin must be a non-empty string")
    if "*" in origin:
        raise Refused(BrokerReason.POLICY_INVALID, "wildcard origins are not allowed")
    if "@" in origin:
        raise Refused(BrokerReason.POLICY_INVALID, "origin must not contain userinfo")
    if "[" in origin or "]" in origin:
        raise Refused(BrokerReason.POLICY_INVALID, "IPv6 origins are not allowed")
    if any(character.isspace() for character in origin):
        raise Refused(BrokerReason.POLICY_INVALID, "origin must not contain whitespace")
    parsed = None
    try:
        parsed = urlsplit(origin)
    except ValueError:  # pragma: no cover - urlsplit is lenient
        parsed = None
    if parsed is None:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin is not a valid URL")
    if parsed.scheme != "https":
        raise Refused(BrokerReason.HTTPS_REQUIRED, "only https origins are allowed")
    if parsed.path or parsed.query or parsed.fragment:
        raise Refused(BrokerReason.POLICY_INVALID, "origin must not contain a path, query or fragment")
    host = parsed.hostname
    if not host:
        raise Refused(BrokerReason.POLICY_INVALID, "origin has no host")
    if host != host.lower():
        raise Refused(BrokerReason.POLICY_INVALID, "origin host must be lowercase")
    port: int | None = None
    port_invalid = False
    try:
        port = parsed.port
    except ValueError:
        port_invalid = True
    if port_invalid:
        raise Refused(BrokerReason.POLICY_INVALID, "origin port is invalid")
    if port is not None and not 1 <= port <= 65535:  # pragma: no cover - urlsplit guards
        raise Refused(BrokerReason.POLICY_INVALID, "origin port is out of range")
    canonical = f"https://{host}" + (f":{port}" if port is not None else "")
    if canonical != origin:
        raise Refused(
            BrokerReason.POLICY_INVALID, "origin is not in canonical https://host[:port] form"
        )
    return canonical


def caller_origin(origin: object) -> str:
    """Validate an *untrusted* caller origin without leaking config semantics.

    Caller-supplied origins can only fail with caller-facing reasons
    (``HTTPS_REQUIRED`` / ``ORIGIN_NOT_ALLOWED``); ``POLICY_INVALID`` is reserved
    for trusted configuration so a violation can never be confused with a
    misconfiguration.
    """

    if not isinstance(origin, str) or not origin:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin must be a non-empty string")
    if "*" in origin or "@" in origin or "[" in origin or "]" in origin:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin shape is not allowed")
    if any(character.isspace() for character in origin):
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin must not contain whitespace")
    parsed = None
    try:
        parsed = urlsplit(origin)
    except ValueError:  # pragma: no cover - defensive
        parsed = None
    if parsed is None:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin is not a valid URL")
    if parsed.scheme != "https":
        raise Refused(BrokerReason.HTTPS_REQUIRED, "only https origins are allowed")
    if parsed.path or parsed.query or parsed.fragment:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin must not contain a path")
    host = parsed.hostname
    if not host or host != host.lower():
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin host is invalid")
    port: int | None = None
    port_invalid = False
    try:
        port = parsed.port
    except ValueError:
        port_invalid = True
    if port_invalid:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin port is invalid")
    canonical = f"https://{host}" + (f":{port}" if port is not None else "")
    if canonical != origin:
        raise Refused(BrokerReason.ORIGIN_NOT_ALLOWED, "origin is not canonical")
    return canonical


def _check_bound(label: str, value: object, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Refused(BrokerReason.POLICY_INVALID, f"{label} must be an int")
    if not low <= value <= high:
        raise Refused(BrokerReason.POLICY_INVALID, f"{label} must be within {low}..{high}")


@dataclass(frozen=True, slots=True)
class BrokerPolicy:
    """Frozen broker configuration; :meth:`validate` is the gate."""

    allowed_origins: frozenset[str]
    allowed_routes: tuple[RouteRule, ...]
    model_allowlist: frozenset[str]
    max_requests_per_capability: int
    max_request_bytes: int
    max_response_bytes: int
    request_timeout_s: int
    allow_redirects: bool = False
    tls_verify: bool = True
    max_capability_ttl_s: int = 900

    def validate(self) -> None:
        """Fail closed unless every policy invariant holds."""

        self._validate_origins()
        self._validate_routes()
        self._validate_models()
        _check_bound(
            "max_requests_per_capability",
            self.max_requests_per_capability,
            1,
            MAX_REQUESTS_PER_CAPABILITY_LIMIT,
        )
        _check_bound("max_request_bytes", self.max_request_bytes, 1, MAX_REQUEST_BYTES_LIMIT)
        _check_bound("max_response_bytes", self.max_response_bytes, 1, MAX_RESPONSE_BYTES_LIMIT)
        _check_bound("request_timeout_s", self.request_timeout_s, 1, MAX_REQUEST_TIMEOUT_S)
        _check_bound(
            "max_capability_ttl_s", self.max_capability_ttl_s, 1, MAX_CAPABILITY_TTL_LIMIT_S
        )
        if self.allow_redirects is not False:
            raise Refused(BrokerReason.POLICY_INVALID, "redirects must stay disabled")
        if self.tls_verify is not True:
            raise Refused(BrokerReason.POLICY_INVALID, "TLS verification must stay enabled")

    def _validate_origins(self) -> None:
        if not isinstance(self.allowed_origins, frozenset):
            raise Refused(BrokerReason.POLICY_INVALID, "allowed_origins must be a frozenset")
        if not self.allowed_origins:
            raise Refused(BrokerReason.POLICY_INVALID, "allowed_origins must not be empty")
        for origin in self.allowed_origins:
            if not isinstance(origin, str):
                raise Refused(
                    BrokerReason.POLICY_INVALID, "allowed_origins members must be strings"
                )
            canonical_origin(origin)

    def _validate_routes(self) -> None:
        if not isinstance(self.allowed_routes, tuple):
            raise Refused(BrokerReason.POLICY_INVALID, "allowed_routes must be a tuple")
        if not self.allowed_routes:
            raise Refused(BrokerReason.POLICY_INVALID, "allowed_routes must not be empty")
        seen: set[tuple[str, str]] = set()
        for rule in self.allowed_routes:
            if not isinstance(rule, RouteRule):
                raise Refused(BrokerReason.POLICY_INVALID, "allowed_routes entries must be RouteRule")
            rule.validate()
            key = (rule.method, rule.path_pattern)
            if key in seen:
                raise Refused(BrokerReason.POLICY_INVALID, "duplicate route rule")
            seen.add(key)

    def _validate_models(self) -> None:
        if not isinstance(self.model_allowlist, frozenset):
            raise Refused(BrokerReason.POLICY_INVALID, "model_allowlist must be a frozenset")
        if not self.model_allowlist:
            raise Refused(BrokerReason.POLICY_INVALID, "model_allowlist must not be empty")
        for model in self.model_allowlist:
            if not isinstance(model, str):
                raise Refused(
                    BrokerReason.POLICY_INVALID, "model_allowlist members must be strings"
                )
            if "*" in model:
                raise Refused(BrokerReason.POLICY_INVALID, "wildcard models are not allowed")
            if _MODEL_ID.fullmatch(model) is None:
                raise Refused(BrokerReason.POLICY_INVALID, f"model id {model!r} is invalid")

    def route_for(self, method: str, path: str) -> RouteRule | None:
        for rule in self.allowed_routes:
            if rule.matches(method, path):
                return rule
        return None

    def method_allowed_for_path(self, path: str) -> bool:
        return any(rule.path_matches(path) for rule in self.allowed_routes)

    def route_id_for(self, method: str, path: str) -> str | None:
        rule = self.route_for(method, path)
        return rule.route_id() if rule is not None else None


__all__ = [
    "ALLOWED_METHODS",
    "BrokerPolicy",
    "MAX_CAPABILITY_TTL_LIMIT_S",
    "MAX_REQUESTS_PER_CAPABILITY_LIMIT",
    "MAX_REQUEST_BYTES_LIMIT",
    "MAX_RESPONSE_BYTES_LIMIT",
    "MAX_REQUEST_TIMEOUT_S",
    "MAX_WILDCARD_SEGMENTS",
    "RouteRule",
    "caller_origin",
    "canonical_origin",
]
