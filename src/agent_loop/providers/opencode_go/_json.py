"""Internal strict JSON decoding shared by the PIN, usage and result parsers.

All provider/PIN bytes are untrusted.  ``json.loads`` alone accepts duplicate
object keys (last one wins), non-finite floats and arbitrarily deep nesting;
each of those turns a "reject the input" decision into an ambiguity, so this
module rejects them before any schema logic runs.

The module is intentionally private (leading underscore): public callers use
:func:`agent_loop.providers.opencode_go.config.load_pin`,
``UsageSnapshot.parse`` and ``TaskResult.parse``.
"""

from __future__ import annotations

import json
import math
from typing import Any, Final

MAX_PIN_BYTES: Final = 64 * 1024
MAX_USAGE_BYTES: Final = 64 * 1024
MAX_RESULT_BYTES: Final = 1024 * 1024

#: Explicit protocol nesting bound.  ``json.loads`` recurses on the C stack and
#: its failure mode (RecursionError) depends on interpreter limits; this fixed
#: bound makes depth a stable, testable rejection instead.
MAX_JSON_DEPTH: Final = 32

_UTF8_BOM: Final = b"\xef\xbb\xbf"


class JsonRejected(Exception):
    """Raised when payload is not a strictly-decodable JSON object."""

    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__(detail)


def _check_depth(text: str) -> None:
    """Reject nesting deeper than :data:`MAX_JSON_DEPTH` before decoding.

    The scan only tracks string state so structural characters inside strings
    are ignored; balance is left to ``json.loads``.
    """

    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        else:
            if char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise JsonRejected("json.depth")
            elif char in "}]":
                depth -= 1


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise JsonRejected("json.duplicate_key")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise JsonRejected("json.non_finite")


def _parse_finite_float(text: str) -> float:
    """Parse a JSON float, rejecting exponent overflow (e.g. ``1e309`` -> inf)."""

    value = float(text)
    if not math.isfinite(value):
        raise JsonRejected("json.non_finite")
    return value


def strict_load_object(payload: str | bytes | bytearray, *, max_bytes: int) -> dict[str, Any]:
    """Decode ``payload`` as a UTF-8 JSON object or raise :class:`JsonRejected`.

    Rejects: unsupported input types, size over ``max_bytes``, UTF-8 BOM,
    invalid UTF-8, JSON syntax errors, ``NaN``/``Infinity`` constants,
    duplicate object keys at any depth and non-object top levels.
    """

    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive int")

    if isinstance(payload, (bytes, bytearray)):
        if isinstance(payload, bytearray) and len(payload) > max_bytes:
            raise JsonRejected("json.too_large")
        raw = bytes(payload)
        if raw.startswith(_UTF8_BOM):
            raise JsonRejected("json.bom")
        if len(raw) > max_bytes:
            raise JsonRejected("json.too_large")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise JsonRejected("json.encoding") from None
    elif isinstance(payload, str):
        # UTF-8 needs at least one byte per character.
        if len(payload) > max_bytes:
            raise JsonRejected("json.too_large")
        try:
            raw = payload.encode("utf-8")
        except UnicodeEncodeError:
            raise JsonRejected("json.encoding") from None
        if len(raw) > max_bytes:
            raise JsonRejected("json.too_large")
        text = payload
    else:
        raise JsonRejected("json.type")

    try:
        _check_depth(text)
        decoded = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except JsonRejected:
        raise
    except RecursionError:
        raise JsonRejected("json.depth") from None
    except ValueError:
        raise JsonRejected("json.syntax") from None

    if not isinstance(decoded, dict):
        raise JsonRejected("json.object_required")
    return decoded


__all__ = [
    "MAX_PIN_BYTES",
    "MAX_USAGE_BYTES",
    "MAX_RESULT_BYTES",
    "MAX_JSON_DEPTH",
    "JsonRejected",
    "strict_load_object",
]
