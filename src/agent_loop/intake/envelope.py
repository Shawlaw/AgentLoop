"""Strict parser for the frozen ``issue-task:v1`` Issue-body envelope (A02).

Threat boundary
---------------
An Issue body is fully attacker-controlled.  Only the single fenced JSON block
between the two v1 markers carries machine-readable data; everything else is
display-only text that must never influence authorization, scope or commands.
The parser therefore refuses rather than repairs:

* bodies above 64 KiB, non UTF-8 bytes and a UTF-8 BOM;
* zero, several or out-of-order markers, alternative marker spellings and
  marker versions other than ``v1``;
* zero, several or non-``json`` fences, stray text inside the envelope and
  trailing content after the closing fence;
* empty fenced blocks and JSON payloads that do not decode to an object.

The returned :class:`ParsedEnvelope` records the SHA-256 of the *raw body
bytes*; that digest (not the display text) is what authorization binds.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final

from .errors import IntakeError, IntakeReason
from .strictjson import loads_strict, sha256_hex

__all__ = [
    "CLOSE_MARKER",
    "MAX_BODY_BYTES",
    "OPEN_MARKER",
    "ParsedEnvelope",
    "parse_issue_body",
]

#: Exact marker spellings required by Issue Task Protocol 1.0.0.
OPEN_MARKER: Final[str] = "<!-- issue-task:v1 -->"
CLOSE_MARKER: Final[str] = "<!-- /issue-task -->"

#: Maximum Issue body size in bytes (protocol limit).
MAX_BODY_BYTES: Final[int] = 65_536

_UTF8_BOM: Final[bytes] = b"\xef\xbb\xbf"

# Marker scanners are deliberately permissive: they exist to *detect* variants
# (spacing, version, case) so the parser can reject them explicitly instead of
# silently ignoring an additional envelope hidden in the display text.
_OPEN_MARKER_RE = re.compile(r"<!--\s*issue-task\s*:\s*([^\s<>]+)\s*-->")
_CLOSE_MARKER_RE = re.compile(r"<!--\s*/\s*issue-task(?:\s*:\s*[^\s<>]+)?\s*-->")

_FENCE_OPEN_CHARS: Final[str] = "```"
_FENCE_CLOSE: Final[str] = "```"


@dataclass(frozen=True)
class ParsedEnvelope:
    """Result of a successful envelope parse.

    ``payload`` is untrusted data: schema-validated, but never an authorization
    source by itself.  ``display_text`` is the human-readable remainder of the
    body and must only be used for presentation (never parsed for commands,
    paths, secrets or policy).  ``body_sha256`` covers the exact raw bytes that
    the maintainer approved.
    """

    payload: dict[str, Any]
    display_text: str
    body_sha256: str
    payload_text: str
    payload_sha256: str


def _split_lines(region: str) -> list[str]:
    return region.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _extract_payload_text(region: str) -> str:
    """Return the JSON text inside the single fenced block of ``region``."""

    lines = _split_lines(region)
    index = 0
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        raise IntakeError(IntakeReason.FENCE_INVALID, "empty_payload")

    opening = lines[index].rstrip()
    if not opening.startswith(_FENCE_OPEN_CHARS):
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_missing")
    language = opening[len(_FENCE_OPEN_CHARS):].strip()
    if language.lower() != "json":
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_language")

    content: list[str] = []
    closing_index: int | None = None
    for position in range(index + 1, len(lines)):
        candidate = lines[position].strip()
        if candidate.startswith(_FENCE_CLOSE):
            if candidate != _FENCE_CLOSE:
                # ``\`\`\`json`` or ``\`\`\`python`` inside the block means a
                # second/nested fence: always a rejection, never a guess.
                raise IntakeError(IntakeReason.FENCE_INVALID, "fence_marker_form")
            closing_index = position
            break
        content.append(lines[position])
    if closing_index is None:
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_unterminated")

    for position in range(closing_index + 1, len(lines)):
        if lines[position].strip():
            raise IntakeError(IntakeReason.FENCE_INVALID, "trailing_content_in_envelope")

    payload_text = "\n".join(content).strip("\n")
    if not payload_text.strip():
        raise IntakeError(IntakeReason.FENCE_INVALID, "empty_payload")
    return payload_text


def parse_issue_body(body: bytes | bytearray | memoryview) -> ParsedEnvelope:
    """Parse the single v1 envelope of an Issue body.

    Raises :class:`IntakeError` with a stable reason for every ambiguity; there
    is no tolerant mode and no partial result.
    """

    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("Issue body must be raw bytes")
    raw = bytes(body)
    if len(raw) > MAX_BODY_BYTES:
        raise IntakeError(IntakeReason.BODY_TOO_LARGE, f"bytes_{len(raw)}")
    if raw.startswith(_UTF8_BOM):
        raise IntakeError(IntakeReason.BODY_BOM, "utf8_bom")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise IntakeError(IntakeReason.BODY_NOT_UTF8, "utf8_decode") from None

    openings = list(_OPEN_MARKER_RE.finditer(text))
    if not openings:
        raise IntakeError(IntakeReason.ENVELOPE_MISSING, "open_marker")
    if len(openings) > 1:
        raise IntakeError(IntakeReason.ENVELOPE_DUPLICATE, "open_marker")
    opening = openings[0]
    version = opening.group(1)
    if version != "v1":
        raise IntakeError(IntakeReason.SCHEMA_UNKNOWN_VERSION, f"envelope_{version}")
    if opening.group(0) != OPEN_MARKER:
        raise IntakeError(IntakeReason.ENVELOPE_INVALID, "open_marker_form")

    closings = list(_CLOSE_MARKER_RE.finditer(text))
    if not closings:
        raise IntakeError(IntakeReason.ENVELOPE_MISSING, "close_marker")
    if len(closings) > 1:
        raise IntakeError(IntakeReason.ENVELOPE_DUPLICATE, "close_marker")
    closing = closings[0]
    if closing.group(0) != CLOSE_MARKER:
        raise IntakeError(IntakeReason.ENVELOPE_INVALID, "close_marker_form")
    if closing.start() < opening.end():
        raise IntakeError(IntakeReason.ENVELOPE_ORDER, "close_before_open")

    region = text[opening.end():closing.start()]
    payload_text = _extract_payload_text(region)
    payload = loads_strict(payload_text)
    if not isinstance(payload, dict):
        raise IntakeError(IntakeReason.JSON_INVALID, "top_level_not_object")

    display_text = (text[:opening.start()] + text[closing.end():]).strip()
    return ParsedEnvelope(
        payload=payload,
        display_text=display_text,
        body_sha256=sha256_hex(raw),
        payload_text=payload_text,
        payload_sha256=sha256_hex(payload_text),
    )
