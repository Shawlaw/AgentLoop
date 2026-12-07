"""OpenCode Go headless provider adapter (A01, mock-first).

This package is the reusable adapter kernel for the OpenCode Go inference
surface.  It is intentionally transport-agnostic: real egress is owned by the
A04 broker, so every network-facing dependency is injected and every test runs
offline against :class:`MockTransport`.

Key invariants
--------------
* ``PIN.json`` is ``UNVERIFIED``; :meth:`ProviderPin.require_verified` blocks
  all live entry points until a human verifies CLI version/SHA-256, model ids,
  origin, inference path and usage semantics.
* No credential is accepted, stored, logged or forwarded by this package.
* Untrusted bytes are decoded by a strict JSON loader (duplicate keys,
  non-finite numbers, oversize payloads rejected) and validated against
  exact field sets with stable ``ReasonCode`` failures.
* Only ``TRANSIENT_UPSTREAM`` is retried, within an explicit attempt budget;
  ``429``, timeouts and unknown outcomes are never retried.

See ``README.md`` in this directory for the public API, data boundary and the
list of BLOCKED real-environment checks.
"""

from __future__ import annotations

from ._json import (
    MAX_JSON_DEPTH,
    MAX_PIN_BYTES,
    MAX_RESULT_BYTES,
    MAX_USAGE_BYTES,
    JsonRejected,
    strict_load_object,
)
from .client import (
    DEFAULT_TRANSIENT_ATTEMPTS,
    INFERENCE_PATH,
    MAX_TRANSIENT_ATTEMPTS,
    PAYLOAD_KEYS,
    REQUEST_METHOD,
    TOKEN_MAX_CHARS,
    TOKEN_MIN_CHARS,
    Capability,
    OpenCodeGoClient,
    mask_capability,
)
from .contract import (
    MAX_TASK_DEPTH,
    MAX_TASK_INT_BITS,
    MAX_TASK_KEY_CHARS,
    MAX_TASK_NODES,
    MAX_TASK_STRING_CHARS,
    ascii_json_string_size,
    is_credential_field,
    normalize_field_name,
    project_task,
)
from .config import (
    CONNECT_TIMEOUT_MAX_S,
    CONNECT_TIMEOUT_MIN_S,
    MAX_MODELS,
    MAX_ORIGINS,
    MAX_REQUEST_BYTES_MAX,
    MAX_REQUEST_BYTES_MIN,
    MAX_RESPONSE_BYTES_MAX,
    MAX_RESPONSE_BYTES_MIN,
    MAX_TOTAL_MAX_S,
    MAX_TOTAL_MIN_S,
    PinStatus,
    ProviderPin,
    default_pin_path,
    load_default_pin,
    load_pin,
    parse_pin_json,
)
from .errors import (
    MAX_DETAIL_CHARS,
    AuthBlocked,
    ConfigInvalid,
    DeadlineExceeded,
    HeaderForbidden,
    LiveExecutionBlocked,
    ModelNotAllowed,
    OriginNotAllowed,
    PinUnverified,
    PossiblyBilledTimeout,
    ProtocolViolation,
    ProviderError,
    QuotaExhausted,
    RateLimited,
    ReasonCode,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    TlsRequired,
    TransientUpstream,
    TransportTimeout,
    UnknownUsage,
)
from .result import (
    MAX_FILES_CHANGED,
    MAX_PATH_CHARS,
    MAX_SUMMARY_CHARS,
    TaskResult,
    TaskStatus,
)
from .session import (
    DEFAULT_USER_AGENT,
    RESERVED_HEADERS,
    SESSION_HEADER,
    SESSION_ID_MAX_CHARS,
    SESSION_ID_MIN_CHARS,
    SessionFactory,
    SessionId,
    build_headers,
    default_session_factory,
)
from .transport import (
    ALLOWED_METHODS,
    MAX_REQUEST_HEADERS,
    MAX_RESPONSE_HEADERS,
    REQUEST_HEADER_ALLOWLIST,
    BrokerRequest,
    BrokerResponse,
    BrokerTransport,
    EgressClient,
    MockTransport,
    Transport,
    is_json_content_type,
    request_size,
    response_size,
)
from .usage import (
    MAX_WINDOWS,
    REASON_OK,
    REASON_POSSIBLY_BILLED_TIMEOUT,
    REASON_QUOTA_EXHAUSTED,
    REASON_RATE_LIMITED,
    REASON_RATE_LIMITED_NO_RESET,
    REASON_RETRY_AFTER_CLAMPED,
    REASON_TIMEOUT,
    REASON_USAGE_MISSING,
    WINDOW_KINDS,
    DecisionKind,
    QuotaDecision,
    QuotaPolicy,
    UsageSnapshot,
    UsageWindow,
    classify,
)

__all__ = [
    # errors
    "ReasonCode",
    "ProviderError",
    "PinUnverified",
    "LiveExecutionBlocked",
    "ModelNotAllowed",
    "OriginNotAllowed",
    "TlsRequired",
    "RedirectRefused",
    "RequestTooLarge",
    "ResponseTooLarge",
    "ProtocolViolation",
    "AuthBlocked",
    "QuotaExhausted",
    "RateLimited",
    "TransientUpstream",
    "PossiblyBilledTimeout",
    "UnknownUsage",
    "ConfigInvalid",
    "HeaderForbidden",
    "TransportTimeout",
    "DeadlineExceeded",
    "MAX_DETAIL_CHARS",
    # contract / projection
    "project_task",
    "is_credential_field",
    "normalize_field_name",
    "ascii_json_string_size",
    "MAX_TASK_DEPTH",
    "MAX_TASK_NODES",
    "MAX_TASK_STRING_CHARS",
    "MAX_TASK_KEY_CHARS",
    "MAX_TASK_INT_BITS",
    # config / pin
    "ProviderPin",
    "PinStatus",
    "parse_pin_json",
    "load_pin",
    "default_pin_path",
    "load_default_pin",
    "CONNECT_TIMEOUT_MIN_S",
    "CONNECT_TIMEOUT_MAX_S",
    "MAX_TOTAL_MIN_S",
    "MAX_TOTAL_MAX_S",
    "MAX_REQUEST_BYTES_MIN",
    "MAX_REQUEST_BYTES_MAX",
    "MAX_RESPONSE_BYTES_MIN",
    "MAX_RESPONSE_BYTES_MAX",
    "MAX_MODELS",
    "MAX_ORIGINS",
    # session
    "SessionId",
    "SessionFactory",
    "default_session_factory",
    "build_headers",
    "SESSION_HEADER",
    "SESSION_ID_MIN_CHARS",
    "SESSION_ID_MAX_CHARS",
    "DEFAULT_USER_AGENT",
    "RESERVED_HEADERS",
    # transport
    "BrokerRequest",
    "BrokerResponse",
    "Transport",
    "EgressClient",
    "BrokerTransport",
    "MockTransport",
    "request_size",
    "response_size",
    "is_json_content_type",
    "REQUEST_HEADER_ALLOWLIST",
    "MAX_REQUEST_HEADERS",
    "MAX_RESPONSE_HEADERS",
    "ALLOWED_METHODS",
    # usage
    "UsageWindow",
    "UsageSnapshot",
    "QuotaPolicy",
    "QuotaDecision",
    "DecisionKind",
    "classify",
    "WINDOW_KINDS",
    "MAX_WINDOWS",
    "REASON_OK",
    "REASON_POSSIBLY_BILLED_TIMEOUT",
    "REASON_TIMEOUT",
    "REASON_RATE_LIMITED",
    "REASON_RATE_LIMITED_NO_RESET",
    "REASON_RETRY_AFTER_CLAMPED",
    "REASON_QUOTA_EXHAUSTED",
    "REASON_USAGE_MISSING",
    # result
    "TaskResult",
    "TaskStatus",
    "MAX_SUMMARY_CHARS",
    "MAX_FILES_CHANGED",
    "MAX_PATH_CHARS",
    # client
    "OpenCodeGoClient",
    "Capability",
    "mask_capability",
    "INFERENCE_PATH",
    "REQUEST_METHOD",
    "PAYLOAD_KEYS",
    "DEFAULT_TRANSIENT_ATTEMPTS",
    "MAX_TRANSIENT_ATTEMPTS",
    "TOKEN_MIN_CHARS",
    "TOKEN_MAX_CHARS",
    # strict json (internal, exported for evidence tooling)
    "strict_load_object",
    "JsonRejected",
    "MAX_JSON_DEPTH",
    "MAX_PIN_BYTES",
    "MAX_USAGE_BYTES",
    "MAX_RESULT_BYTES",
]
