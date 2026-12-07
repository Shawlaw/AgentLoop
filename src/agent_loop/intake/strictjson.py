"""Strict JSON parsing and canonical serialization (A02).

Threat boundary
---------------
Issue bodies and GraphQL responses are attacker-influenced bytes.  The parser
used for authorization-relevant payloads must reject every construct whose
meaning is implementation-defined:

* non UTF-8 byte sequences, UTF-8 BOM and lone surrogate code points;
* duplicate object keys (``json`` keeps the last one by default);
* non-standard numbers (``NaN``/``Infinity`` literals and overflow to ``inf``);
* integer tokens beyond :data:`MAX_INTEGER_DIGITS` (the interpreter's own
  decimal conversion limit is not a contract, so it is bounded explicitly and
  mapped to a stable reason instead of leaking a bare ``ValueError``);
* unbounded nesting depth and unbounded node counts (parser DoS);
* payloads larger than the envelope budget.

Anything rejected raises :class:`agent_loop.intake.errors.IntakeError` with a
stable reason code.  There is no lenient mode; callers that need to accept
untrusted text must do so explicitly with another parser outside the control
path.

``canonical_json_bytes`` is the single serializer used for hashing task IDs and
fingerprints.  It mirrors the frozen protocol rule
(``ensure_ascii=True``, compact separators, JSON ``null`` preserved, no ``NaN``)
and refuses values that would not round-trip through strict JSON.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Final

from .errors import IntakeError, IntakeReason

__all__ = [
    "MAX_DEPTH",
    "MAX_INTEGER_DIGITS",
    "MAX_NODES",
    "MAX_TEXT_BYTES",
    "canonical_json_bytes",
    "loads_strict",
    "sha256_hex",
]

#: Maximum nesting depth of containers (root container has depth ``0``).
MAX_DEPTH: Final[int] = 32
#: Maximum number of JSON values (containers and scalars) in one document.
MAX_NODES: Final[int] = 20_000
#: Maximum size of a strict-JSON document, in bytes.
MAX_TEXT_BYTES: Final[int] = 262_144
#: Maximum number of decimal digits in one integer token.
MAX_INTEGER_DIGITS: Final[int] = 20

_UTF8_BOM: Final[bytes] = b"\xef\xbb\xbf"

# Surrogate code points can only reach a Python ``str`` through a JSON escape
# such as ``"\ud800"``; they cannot be encoded as proper UTF-8 and would break
# digest canonicalization.
_SURROGATE_MIN: Final[int] = 0xD800
_SURROGATE_MAX: Final[int] = 0xDFFF


class _DuplicateKey(Exception):
    """Internal signal raised from ``object_pairs_hook``."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


class _NonStandardNumber(Exception):
    """Internal signal raised for ``NaN``/``Infinity`` literals."""


class _IntegerTooLarge(Exception):
    """Internal signal raised for an integer token beyond the explicit bound."""


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise _NonStandardNumber(name)


def _parse_int(token: str) -> int:
    """Parse an integer token under an explicit, interpreter-independent bound.

    ``json`` lets ``parse_int`` see the raw token, so the digit count can be
    checked *before* CPython's decimal conversion limit (a host setting) ever
    raises a bare ``ValueError``.
    """

    digits = token[1:] if token[:1] in {"-", "+"} else token
    if not digits.isdigit() or len(digits) > MAX_INTEGER_DIGITS:
        raise _IntegerTooLarge(token)
    return int(token)


def _check_string(value: str) -> None:
    for char in value:
        code = ord(char)
        if _SURROGATE_MIN <= code <= _SURROGATE_MAX:
            raise IntakeError(IntakeReason.JSON_SURROGATE, "lone_surrogate")


def _walk_and_limit(root: Any, *, max_depth: int, max_nodes: int) -> None:
    """Iteratively enforce node count, nesting depth and value domain."""

    stack: list[tuple[Any, int]] = [(root, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > max_nodes:
            raise IntakeError(IntakeReason.JSON_TOO_LARGE, "node_limit")
        if isinstance(node, dict):
            if depth >= max_depth:
                raise IntakeError(IntakeReason.JSON_TOO_DEEP, "depth_limit")
            for key, value in node.items():
                if not isinstance(key, str):  # pragma: no cover - json guarantees str keys
                    raise IntakeError(IntakeReason.JSON_INVALID, "non_string_key")
                _check_string(key)
                stack.append((value, depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= max_depth:
                raise IntakeError(IntakeReason.JSON_TOO_DEEP, "depth_limit")
            for value in node:
                stack.append((value, depth + 1))
        elif isinstance(node, str):
            _check_string(node)
        elif node is None or isinstance(node, (bool, int)):
            continue
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise IntakeError(IntakeReason.JSON_NONSTANDARD_NUMBER, "non_finite_float")
        else:  # pragma: no cover - json.loads cannot produce other types
            raise IntakeError(IntakeReason.JSON_INVALID, "unsupported_type")


def _text_from_payload(payload: str | bytes | bytearray | memoryview) -> str:
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw = bytes(payload)
        if raw.startswith(_UTF8_BOM):
            raise IntakeError(IntakeReason.BODY_BOM, "utf8_bom")
        if len(raw) > MAX_TEXT_BYTES:
            raise IntakeError(IntakeReason.JSON_TOO_LARGE, "byte_limit")
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise IntakeError(IntakeReason.BODY_NOT_UTF8, "utf8_decode") from None
    if isinstance(payload, str):
        if payload.startswith("\ufeff"):
            raise IntakeError(IntakeReason.BODY_BOM, "utf8_bom")
        try:
            encoded = payload.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise IntakeError(IntakeReason.JSON_SURROGATE, "lone_surrogate") from None
        if len(encoded) > MAX_TEXT_BYTES:
            raise IntakeError(IntakeReason.JSON_TOO_LARGE, "byte_limit")
        return payload
    raise TypeError("payload must be str or bytes")


def loads_strict(
    payload: str | bytes | bytearray | memoryview,
    *,
    max_depth: int = MAX_DEPTH,
    max_nodes: int = MAX_NODES,
) -> Any:
    """Parse JSON with no ambiguous or implementation-defined construct.

    Returns whatever ``json.loads`` would return; the caller remains
    responsible for checking the top-level type (the envelope parser requires
    an object).  Raises :class:`IntakeError` for every refusal.
    """

    text = _text_from_payload(payload)
    if not text.strip():
        raise IntakeError(IntakeReason.JSON_INVALID, "empty_document")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
        )
    except _DuplicateKey:
        raise IntakeError(IntakeReason.JSON_DUPLICATE_KEY, "duplicate_key") from None
    except _NonStandardNumber:
        raise IntakeError(IntakeReason.JSON_NONSTANDARD_NUMBER, "constant_literal") from None
    except _IntegerTooLarge:
        raise IntakeError(IntakeReason.JSON_INTEGER_TOO_LARGE, "integer_token_limit") from None
    except RecursionError:
        raise IntakeError(IntakeReason.JSON_TOO_DEEP, "parser_recursion") from None
    except json.JSONDecodeError as exc:
        raise IntakeError(
            IntakeReason.JSON_INVALID, f"parse_error_line_{exc.lineno}_col_{exc.colno}"
        ) from None
    except ValueError:
        # Any other conversion failure (for example a host-specific decimal
        # limit) is still a stable, fail-closed JSON rejection.
        raise IntakeError(IntakeReason.JSON_INVALID, "parse_error") from None
    _walk_and_limit(parsed, max_depth=max_depth, max_nodes=max_nodes)
    return parsed


def canonical_json_bytes(obj: Any, *, sort_keys: bool = True) -> bytes:
    """Serialize ``obj`` deterministically for hashing and comparison.

    Mirrors the frozen protocol rule ``ensure_ascii=True`` with compact
    separators; ``None`` is preserved as JSON ``null``.  Values that strict JSON
    cannot represent (non-finite floats, lone surrogates, unsupported types)
    raise :class:`IntakeError` instead of producing a surprising digest.
    """

    _walk_and_limit(obj, max_depth=MAX_DEPTH, max_nodes=MAX_NODES)
    try:
        text = json.dumps(
            obj,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=sort_keys,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise IntakeError(
            IntakeReason.JSON_INVALID, f"not_canonicalizable_{type(exc).__name__}"
        ) from None
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:  # pragma: no cover - guarded by _walk_and_limit
        raise IntakeError(IntakeReason.JSON_SURROGATE, "lone_surrogate") from None


def sha256_hex(data: bytes | bytearray | memoryview | str) -> str:
    """Return the lowercase hex SHA-256 of ``data``.

    Strings are UTF-8 encoded with strict error handling; a lone surrogate is a
    rejection rather than a silent replacement.
    """

    if isinstance(data, str):
        try:
            data = data.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise IntakeError(IntakeReason.JSON_SURROGATE, "lone_surrogate") from None
    return hashlib.sha256(bytes(data)).hexdigest()
