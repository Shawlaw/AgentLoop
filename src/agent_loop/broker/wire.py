"""Wire-level grammar for broker paths and headers (A04).

Threat boundary
---------------
The broker only ever forwards data it has fully validated *and canonicalised*.
This module is the single place where that grammar lives, so route definitions
and request paths cannot drift apart and there is exactly one representation of a
path or header pair that can reach the transport.

Path grammar
------------
A path is ``/`` followed by one or more segments separated by ``/``.  A segment
is one or more characters from the unreserved set ``A-Z a-z 0-9 - . _ ~``.  In
particular percent-encoding is refused outright: ``%2e``, ``%2f``, ``%5c`` and
``%00`` are ambiguous decodings of traversal, separator and control characters,
and an upstream component that decodes a path would resolve it to a route the
broker never authorized.  Refusing all encodings removes the ambiguity instead
of trying to normalise it.

Header grammar
--------------
Caller header names are lowercase RFC 7230 tokens; values are printable ASCII
without CR/LF/NUL (no wire injection, no obs-fold, no non-ASCII smuggling).
Count, per-name, per-value and aggregate byte ceilings are enforced here and
again at the transport boundary.
"""

from __future__ import annotations

import re
import string

from .errors import BrokerReason, Refused

# -- path ------------------------------------------------------------------

MAX_PATH_CHARS = 512
MAX_SEGMENT_CHARS = 128
MAX_PATH_SEGMENTS = 16

_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")
_DIGITS_HEX = frozenset(string.hexdigits)


def _refuse_path(detail: str) -> Refused:
    return Refused(BrokerReason.PATH_INVALID, detail)


def validate_path(path: object) -> str:
    """Validate and return the single canonical request path representation."""

    if not isinstance(path, str) or not path:
        raise _refuse_path("path must be a non-empty string")
    if len(path) > MAX_PATH_CHARS:
        raise _refuse_path(f"path exceeds {MAX_PATH_CHARS} characters")
    if not path.startswith("/"):
        raise _refuse_path("path must be absolute")
    if path == "/":
        raise _refuse_path("path must name a route, not the root")
    if path.endswith("/"):
        raise _refuse_path("path must not end with '/'")
    if "//" in path:
        raise _refuse_path("path must not contain empty segments")
    if "%" in path or "\\" in path:
        raise _refuse_path("percent-encoding and backslashes are not allowed")
    if any(character not in _UNRESERVED and character != "/" for character in path):
        raise _refuse_path("path contains a character outside the allowed grammar")
    segments = path.split("/")[1:]
    if len(segments) > MAX_PATH_SEGMENTS:
        raise _refuse_path(f"path has more than {MAX_PATH_SEGMENTS} segments")
    for segment in segments:
        if segment in {".", ".."}:
            raise _refuse_path("dot segments are not allowed")
        if len(segment) > MAX_SEGMENT_CHARS:
            raise _refuse_path(f"path segment exceeds {MAX_SEGMENT_CHARS} characters")
    return path


def validate_route_pattern(pattern: object) -> str:
    """Validate an allowlisted route pattern; ``*`` may stand for one segment."""

    if not isinstance(pattern, str) or not pattern:
        raise Refused(BrokerReason.POLICY_INVALID, "route pattern must be a non-empty string")
    if not pattern.startswith("/"):
        raise Refused(BrokerReason.POLICY_INVALID, "route pattern must be absolute")
    if pattern == "/" or pattern.endswith("/") or "//" in pattern:
        raise Refused(BrokerReason.POLICY_INVALID, "route pattern is not normalised")
    if "%" in pattern or "\\" in pattern:
        raise Refused(BrokerReason.POLICY_INVALID, "route pattern must not use escaping")
    segments = pattern.split("/")[1:]
    if len(segments) > MAX_PATH_SEGMENTS:
        raise Refused(BrokerReason.POLICY_INVALID, "route pattern has too many segments")
    for segment in segments:
        if segment == "*":
            continue
        if segment in {".", ".."}:
            raise Refused(BrokerReason.POLICY_INVALID, "route pattern has a dot segment")
        if len(segment) > MAX_SEGMENT_CHARS:
            raise Refused(BrokerReason.POLICY_INVALID, "route segment is too long")
        if any(character not in _UNRESERVED for character in segment):
            raise Refused(BrokerReason.POLICY_INVALID, "route segment is outside the grammar")
    return pattern


def path_segments(path: str) -> tuple[str, ...]:
    return tuple(path.split("/")[1:])


def route_matches(pattern: str, path: str) -> bool:
    """Match one validated route pattern against one validated path."""

    pattern_segments = path_segments(pattern)
    path_segments_ = path_segments(path)
    if len(pattern_segments) != len(path_segments_):
        return False
    for expected, found in zip(pattern_segments, path_segments_):
        if expected == "*":
            if not found:
                return False
            continue
        if expected != found:
            return False
    return True


# -- headers ---------------------------------------------------------------

MAX_REQUEST_HEADERS = 16
MAX_REQUEST_HEADER_NAME_BYTES = 64
MAX_REQUEST_HEADER_VALUE_BYTES = 1024
MAX_REQUEST_HEADER_TOTAL_BYTES = 4096

MAX_RESPONSE_HEADERS = 32
MAX_RESPONSE_HEADER_NAME_BYTES = 64
MAX_RESPONSE_HEADER_VALUE_BYTES = 2048
MAX_RESPONSE_HEADER_TOTAL_BYTES = 8192

#: Response headers that must appear at most once.
SINGLETON_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {"content-length", "content-type", "transfer-encoding", "date", "x-request-id"}
)

_CONTENT_LENGTH = re.compile(r"(0|[1-9][0-9]{0,17})")
_TRANSFER_CODINGS = frozenset({"chunked"})

_TOKEN = frozenset(string.ascii_lowercase + string.digits + "!#$%&'*+-.^_`|~")
_PRINTABLE = frozenset(chr(code) for code in range(0x20, 0x7F))


def _refuse_header(detail: str) -> Refused:
    return Refused(BrokerReason.HEADER_INVALID, detail)


def validate_request_headers(
    pairs: object,
    *,
    allowlist: frozenset[str],
    reserved: frozenset[str],
) -> tuple[tuple[str, str], ...]:
    """Validate caller headers: shape, grammar, allowlist and byte ceilings.

    Names must already be lowercase (the canonical form) so that no case-variant
    of an allowlisted name can slip past the comparison.  Values are printable
    ASCII; the returned tuple is the only representation that may reach egress.
    """

    if not isinstance(pairs, (tuple, list)):
        raise _refuse_header("headers must be a sequence of (name, value) pairs")
    if len(pairs) > MAX_REQUEST_HEADERS:
        raise Refused(BrokerReason.HEADER_TOO_LARGE, "too many caller headers")
    seen: set[str] = set()
    validated: list[tuple[str, str]] = []
    total = 0
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise _refuse_header("header pairs must be (name, value)")
        name, value = pair
        if not isinstance(name, str) or not isinstance(value, str):
            raise _refuse_header("header names and values must be strings")
        if not name or name != name.lower():
            raise _refuse_header("header names must be lowercase tokens")
        if name.startswith(":") or any(character not in _TOKEN for character in name):
            raise _refuse_header("header name is not a valid token")
        if len(name.encode("utf-8")) > MAX_REQUEST_HEADER_NAME_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "header name is too long")
        if value and value != value.strip(" "):
            raise _refuse_header("header value has leading or trailing spaces")
        if any(character not in _PRINTABLE for character in value):
            raise _refuse_header("header value must be printable ASCII")
        value_bytes = len(value.encode("ascii"))
        if value_bytes > MAX_REQUEST_HEADER_VALUE_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "header value is too long")
        total += len(name) + value_bytes
        if total > MAX_REQUEST_HEADER_TOTAL_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "aggregate header bytes exceed the ceiling")
        if name in seen:
            raise _refuse_header("duplicate caller header")
        seen.add(name)
        if name in reserved:
            raise Refused(
                BrokerReason.CALLER_CREDENTIAL_FIELD, "caller may not supply credential headers"
            )
        if name not in allowlist:
            raise Refused(BrokerReason.HEADER_NOT_ALLOWED, f"header {name} is not allowed")
        validated.append((name, value))
    return tuple(validated)


def validate_response_headers(pairs: object) -> tuple[tuple[str, str], ...]:
    """Validate provider response headers: shape, grammar and byte ceilings."""

    if not isinstance(pairs, (tuple, list)):
        raise Refused(BrokerReason.RESPONSE_INVALID, "provider headers must be a sequence")
    if len(pairs) > MAX_RESPONSE_HEADERS:
        raise Refused(BrokerReason.RESPONSE_INVALID, "provider sent too many headers")
    validated: list[tuple[str, str]] = []
    total = 0
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header pairs are malformed")
        name, value = pair
        if not isinstance(name, str) or not isinstance(value, str):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider headers must be strings")
        lowered = name.lower()
        if not lowered or any(character not in _TOKEN for character in lowered):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header name is invalid")
        if len(lowered) > MAX_RESPONSE_HEADER_NAME_BYTES:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header name is too long")
        if any(character not in _PRINTABLE for character in value):
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header value is invalid")
        if len(value) > MAX_RESPONSE_HEADER_VALUE_BYTES:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header value is too long")
        total += len(lowered) + len(value)
        if total > MAX_RESPONSE_HEADER_TOTAL_BYTES:
            raise Refused(BrokerReason.RESPONSE_INVALID, "provider header bytes exceed the ceiling")
        validated.append((lowered, value))
    return tuple(validated)


def validate_transport_headers(pairs: object) -> tuple[tuple[str, str], ...]:
    """Validate header shape and wire encoding at the transport boundary.

    This is deliberately independent of the broker's caller allowlist: the
    transport must never emit a malformed or oversized header even if a caller
    of the transport skipped policy checks.
    """

    if not isinstance(pairs, (tuple, list)):
        raise _refuse_header("headers must be a sequence of (name, value) pairs")
    if len(pairs) > MAX_REQUEST_HEADERS:
        raise Refused(BrokerReason.HEADER_TOO_LARGE, "too many headers")
    validated: list[tuple[str, str]] = []
    total = 0
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise _refuse_header("header pairs must be (name, value)")
        name, value = pair
        if not isinstance(name, str) or not isinstance(value, str):
            raise _refuse_header("header names and values must be strings")
        lowered = name.lower()
        if not lowered or any(character not in _TOKEN for character in lowered):
            raise _refuse_header("header name is not a valid token")
        if len(lowered) > MAX_REQUEST_HEADER_NAME_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "header name is too long")
        if any(character not in _PRINTABLE for character in value):
            raise _refuse_header("header value must be printable ASCII")
        value_bytes = len(value.encode("ascii"))
        if value_bytes > MAX_REQUEST_HEADER_VALUE_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "header value is too long")
        total += len(lowered) + value_bytes
        if total > MAX_REQUEST_HEADER_TOTAL_BYTES:
            raise Refused(BrokerReason.HEADER_TOO_LARGE, "aggregate header bytes exceed the ceiling")
        validated.append((lowered, value))
    return tuple(validated)


def validate_response_framing(headers: tuple[tuple[str, str], ...]) -> int | None:
    """Validate HTTP response framing and return the declared body length.

    Returns ``None`` for a legal chunked response (length is implicit), otherwise
    the exact number of body bytes the peer declared.  Refuses duplicate
    singleton headers, conflicting ``Content-Length``/``Transfer-Encoding``,
    unsupported transfer codings, missing framing and non-strict lengths (sign,
    whitespace, leading zeros, fractions, hex).
    """

    if not isinstance(headers, tuple):
        raise Refused(BrokerReason.RESPONSE_INVALID, "provider headers are malformed")
    names = [name for name, _value in headers]
    for singleton in SINGLETON_RESPONSE_HEADERS:
        if names.count(singleton) > 1:
            raise Refused(
                BrokerReason.RESPONSE_INVALID,
                f"duplicate singleton response header {singleton}",
            )
    transfer_values = [value for name, value in headers if name == "transfer-encoding"]
    length_values = [value for name, value in headers if name == "content-length"]
    if transfer_values and length_values:
        raise Refused(
            BrokerReason.RESPONSE_INVALID,
            "response has both content-length and transfer-encoding",
        )
    if transfer_values:
        coding = transfer_values[0].strip().lower()
        if coding not in _TRANSFER_CODINGS:
            raise Refused(
                BrokerReason.RESPONSE_INVALID, "unsupported response transfer-encoding"
            )
        return None
    if not length_values:
        raise Refused(BrokerReason.RESPONSE_INVALID, "response has no length framing")
    raw = length_values[0]
    if _CONTENT_LENGTH.fullmatch(raw) is None:
        raise Refused(BrokerReason.RESPONSE_INVALID, "content-length is not a strict decimal")
    return int(raw)


def validate_secret_header_name(name: object) -> str:
    """Validate the header name the broker injects (trusted configuration)."""

    if not isinstance(name, str) or not name:
        raise Refused(BrokerReason.POLICY_INVALID, "credential header name must be a string")
    lowered = name.lower()
    if any(character not in _TOKEN for character in lowered):
        raise Refused(BrokerReason.POLICY_INVALID, "credential header name is not a token")
    return name


__all__ = [
    "MAX_PATH_CHARS",
    "MAX_PATH_SEGMENTS",
    "MAX_REQUEST_HEADERS",
    "MAX_REQUEST_HEADER_TOTAL_BYTES",
    "MAX_REQUEST_HEADER_VALUE_BYTES",
    "MAX_RESPONSE_HEADERS",
    "MAX_RESPONSE_HEADER_TOTAL_BYTES",
    "MAX_SEGMENT_CHARS",
    "SINGLETON_RESPONSE_HEADERS",
    "path_segments",
    "route_matches",
    "validate_path",
    "validate_request_headers",
    "validate_response_framing",
    "validate_response_headers",
    "validate_route_pattern",
    "validate_secret_header_name",
    "validate_transport_headers",
]
