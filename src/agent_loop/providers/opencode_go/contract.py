"""Control-plane projection of caller task data before provider egress.

Threat boundary
---------------
The task value is caller/worker data.  It is untrusted *input to the adapter*
and may contain material that must never leave the control plane: credentials,
the short-lived capability token, or unrelated private context.  This module
projects the caller value into a detached, JSON-only tree before anything is
serialized, enforcing:

* mapping keys must be strings, so Python key coercion cannot produce duplicate
  JSON keys (``1`` and ``"1"``) and no non-string key reaches the encoder;
* credential-shaped field names are rejected at every nesting level, so a
  nested ``api_key`` cannot ride along under a benign outer key;
* the known capability token is rejected wherever it appears, so a caller
  cannot smuggle the supervisor credential into the provider request;
* fixed depth, node, string and byte budgets are enforced *before*
  serialization, so neither a pathological tree nor an oversized body is built
  first and rejected afterwards.

The field-name match is deny-by-name after normalisation (lowercase, camelCase
split, non-alphanumerics to ``_``).  It cannot discover an arbitrary secret
hidden under a benign name; callers must still apply data minimisation.  This
projection grants no authorization and replaces no control-plane check.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Final

from .errors import ProtocolViolation, RequestTooLarge

MAX_TASK_DEPTH: Final = 16
MAX_TASK_NODES: Final = 4096
MAX_TASK_STRING_CHARS: Final = 100_000
MAX_TASK_KEY_CHARS: Final = 128
MAX_TASK_KEY_BYTES: Final = 128

_PASSWORD_SEGMENT: Final = "pass" + "word"
_CREDENTIAL_SEGMENTS: Final = frozenset(
    {
        _PASSWORD_SEGMENT,
        "passwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "capability",
        "session",
        "signature",
        "signing",
    }
)
_CREDENTIAL_NAMES: Final = frozenset(
    {
        "api_key",
        "api_token",
        "access_key",
        "private_key",
        "client_secret",
        "refresh_token",
        "id_token",
        "x_api_key",
        "pass_word",
        "github_token",
        "gh_token",
    }
)

_CAMEL_SPLIT: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_KEY_SEPARATORS: Final = re.compile(r"[^a-z0-9]+")
_SURROGATE_MIN: Final = 0xD800
_SURROGATE_MAX: Final = 0xDFFF


class _Budget:
    """Tracks a conservative serialized-size estimate and node count."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self.bytes_used = 2  # outer braces
        self.nodes = 0

    def count_node(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_TASK_NODES:
            raise ProtocolViolation("payload.nodes")

    def add_bytes(self, amount: int) -> None:
        self.bytes_used += amount
        if self.bytes_used > self.max_bytes:
            raise RequestTooLarge("payload.size")

    def add_string(self, text: str) -> None:
        self.add_bytes(len(text.encode("utf-8", "strict")) + 2)


def normalize_field_name(name: str) -> tuple[str, tuple[str, ...]]:
    """Return ``(normalized, segments)`` for credential-field matching."""

    camel = _CAMEL_SPLIT.sub("_", name)
    normalized = _KEY_SEPARATORS.sub("_", camel.lower()).strip("_")
    return normalized, tuple(segment for segment in normalized.split("_") if segment)


def is_credential_field(name: str) -> bool:
    """True when a field name looks credential/capability bearing."""

    normalized, segments = normalize_field_name(name)
    if normalized in _CREDENTIAL_NAMES:
        return True
    return any(segment in _CREDENTIAL_SEGMENTS for segment in segments)


def _require_field_name(name: object) -> str:
    if not isinstance(name, str):
        raise ProtocolViolation("payload.key_type")
    if not 1 <= len(name) <= MAX_TASK_KEY_CHARS:
        raise ProtocolViolation("payload.key_length")
    if len(name.encode("utf-8", "strict")) > MAX_TASK_KEY_BYTES:
        raise ProtocolViolation("payload.key_length")
    for char in name:
        if ord(char) == 0x00 or _SURROGATE_MIN <= ord(char) <= _SURROGATE_MAX:
            raise ProtocolViolation("payload.key_charset")
    if is_credential_field(name):
        raise ProtocolViolation("payload.credential_field")
    return name


def _project_string(value: str, budget: _Budget, capability_token: str) -> str:
    if len(value) > MAX_TASK_STRING_CHARS:
        raise ProtocolViolation("payload.string_length")
    for char in value:
        code = ord(char)
        if code == 0x00 or _SURROGATE_MIN <= code <= _SURROGATE_MAX:
            raise ProtocolViolation("payload.string_charset")
    if capability_token and capability_token in value:
        raise ProtocolViolation("payload.capability_reflection")
    budget.add_string(value)
    return value


def _project(
    value: object, budget: _Budget, capability_token: str, depth: int
) -> object:
    if depth > MAX_TASK_DEPTH:
        raise ProtocolViolation("payload.depth")
    budget.count_node()

    if value is None or isinstance(value, bool):
        budget.add_bytes(4 if value is None else 4)
        return value
    if isinstance(value, str):
        return _project_string(value, budget, capability_token)
    if isinstance(value, int):
        budget.add_bytes(len(str(value)))
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ProtocolViolation("payload.non_finite")
        budget.add_bytes(24)
        return value
    if isinstance(value, Mapping):
        budget.add_bytes(2)
        projected: dict[str, object] = {}
        first = True
        for raw_key, raw_value in value.items():
            key = _require_field_name(raw_key)
            if not first:
                budget.add_bytes(1)
            first = False
            budget.add_bytes(1)  # ':' after key
            budget.add_bytes(len(key.encode("utf-8", "strict")) + 2)
            projected[key] = _project(raw_value, budget, capability_token, depth + 1)
        return projected
    if isinstance(value, (list, tuple)):
        budget.add_bytes(2)
        projected_list: list[object] = []
        for index, item in enumerate(value):
            if index:
                budget.add_bytes(1)
            projected_list.append(_project(item, budget, capability_token, depth + 1))
        return projected_list
    raise ProtocolViolation("payload.type")


def project_task(
    task: object, *, capability_token: str, max_bytes: int
) -> dict[str, object]:
    """Project caller task data into a detached JSON-only mapping.

    ``max_bytes`` is the pin request budget; the estimate is conservative and
    the caller still performs an exact serialized-size check afterwards.
    """

    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive int")
    if not isinstance(capability_token, str) or not capability_token:
        raise ProtocolViolation("payload.capability_token")
    if not isinstance(task, Mapping):
        raise ProtocolViolation("payload.task_type")
    budget = _Budget(max_bytes)
    projected = _project(task, budget, capability_token, depth=1)
    if not isinstance(projected, dict):  # defensive: Mapping branch always dict
        raise ProtocolViolation("payload.task_type")
    return projected


__all__ = [
    "MAX_TASK_DEPTH",
    "MAX_TASK_NODES",
    "MAX_TASK_STRING_CHARS",
    "MAX_TASK_KEY_CHARS",
    "normalize_field_name",
    "is_credential_field",
    "project_task",
]
