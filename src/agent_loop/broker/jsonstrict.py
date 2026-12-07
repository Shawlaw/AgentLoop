"""Strict, bounded JSON parsing for both broker boundaries (A04).

Threat boundary
---------------
The broker validates a JSON document and then forwards a JSON document.  If the
parser used for validation differs from the parser used by the provider (or by
the adapter), an attacker can create a document where the broker sees one value
and the peer sees another.  The classic vectors:

* duplicate members - ``{"model":"allowed","model":"forbidden"}``;
* non-finite numbers - ``NaN``/``Infinity`` are accepted by Python's default
  ``json`` decoder but not by strict JSON parsers;
* parser resource exhaustion - extreme nesting raises ``RecursionError`` before
  any explicit depth limit runs, which would surface as a crash instead of a
  stable refusal.

This module therefore uses a strict decoder (duplicate members and non-finite
constants refused), an explicit iterative post-validation of depth, node count,
key and string size, and returns *one canonical representation* that is the only
form the broker sends onward.  All failures map to a caller-supplied stable
reason.
"""

from __future__ import annotations

import json
import math

from .errors import BrokerReason, Refused

MAX_JSON_DEPTH = 24
MAX_JSON_NODES = 4096
MAX_JSON_STRING_CHARS = 65536
MAX_JSON_KEY_CHARS = 256


class _DuplicateMember(ValueError):
    pass


class _NonFiniteNumber(ValueError):
    pass


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateMember(key)
        result[key] = value
    return result


def _reject_constant(token: str) -> object:
    raise _NonFiniteNumber(token)


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise _NonFiniteNumber(token)
    return value


def _walk_bounded(
    value: object,
    *,
    reason: BrokerReason,
    max_string_chars: int,
    key_limit_exempt_path: tuple[str, ...] | None,
) -> None:
    """Iteratively bound depth, nodes, keys and strings (no recursion)."""

    stack = [(value, 1, key_limit_exempt_path)]
    nodes = 0
    while stack:
        current, depth, path_remaining = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise Refused(reason, "JSON document exceeds the node budget")
        if depth > MAX_JSON_DEPTH:
            raise Refused(reason, "JSON document exceeds the depth budget")
        if isinstance(current, dict):
            for key, child in current.items():
                if not isinstance(key, str):  # pragma: no cover - json guarantees str keys
                    raise Refused(reason, "JSON object key is not a string")
                if path_remaining != () and len(key) > MAX_JSON_KEY_CHARS:
                    raise Refused(reason, "JSON object key is too long")
                child_path = (
                    path_remaining[1:] if path_remaining and key == path_remaining[0] else None
                )
                stack.append((child, depth + 1, child_path))
        elif isinstance(current, list):
            for child in current:
                stack.append((child, depth + 1, None))
        elif isinstance(current, str):
            if len(current) > max_string_chars:
                raise Refused(reason, "JSON string value is too long")
        elif isinstance(current, float):
            if not math.isfinite(current):  # pragma: no cover - decoder rejects first
                raise Refused(reason, "JSON number is not finite")


def parse_json(
    data: object,
    *,
    reason: BrokerReason,
    max_bytes: int,
    max_string_chars: int = MAX_JSON_STRING_CHARS,
    key_limit_exempt_path: tuple[str, ...] | None = None,
) -> object:
    """Parse ``data`` strictly and return the single validated representation.

    ``max_string_chars`` bounds string values. A caller may defer the key-size
    check for the direct members of one object using ``key_limit_exempt_path``.
    The caller must validate those keys after decoding. The byte, node and
    depth ceilings still apply to the entire document.
    """

    if not isinstance(data, bytes):
        raise Refused(reason, "JSON payload must be bytes")
    if len(data) > max_bytes:
        raise Refused(reason, "JSON payload exceeds the byte ceiling")
    decoded: str | None = None
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        decoded = None
    if decoded is None:
        raise Refused(reason, "JSON payload is not valid UTF-8")
    if len(decoded) > max_bytes:
        raise Refused(reason, "JSON payload exceeds the character budget")
    failure: str | None = None
    parsed: object = None
    try:
        parsed = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except _DuplicateMember:
        failure = "JSON object has duplicate members"
    except _NonFiniteNumber:
        failure = "JSON document contains a non-finite number"
    except json.JSONDecodeError:
        failure = "JSON document is malformed"
    except RecursionError:
        failure = "JSON document exceeds the parser nesting limit"
    except ValueError:  # pragma: no cover - defensive
        failure = "JSON document is invalid"
    if failure is not None:
        # Raised after the except blocks: the parser exception (whose attributes
        # can contain the raw provider text) is not retained in the chain.
        raise Refused(reason, failure)
    _walk_bounded(
        parsed,
        reason=reason,
        max_string_chars=max_string_chars,
        key_limit_exempt_path=key_limit_exempt_path,
    )
    return parsed


def canonical_json(value: object, *, reason: BrokerReason) -> bytes:
    """Serialise ``value`` into the canonical bytes the broker may forward."""

    encoded: str | None = None
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError):  # pragma: no cover - parsed input is plain JSON
        encoded = None
    if encoded is None:
        raise Refused(reason, "value cannot be serialised as JSON")
    return encoded.encode("utf-8")


def iter_strings(value: object) -> list[str]:
    """Return every string in a parsed JSON document, including object keys."""

    strings: list[str] = []
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            strings.append(current)
        elif isinstance(current, dict):
            for key, child in current.items():
                strings.append(key)
                stack.append(child)
        elif isinstance(current, list):
            stack.extend(current)
    return strings


__all__ = [
    "MAX_JSON_DEPTH",
    "MAX_JSON_KEY_CHARS",
    "MAX_JSON_NODES",
    "MAX_JSON_STRING_CHARS",
    "canonical_json",
    "iter_strings",
    "parse_json",
]
