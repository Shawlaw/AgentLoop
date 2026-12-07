"""Strict parser for the frozen ``issue-task:v1`` Issue-body envelope (A02).

Threat boundary
---------------
An Issue body is fully attacker-controlled.  Only the single fenced JSON block
between the two v1 markers carries machine-readable data; everything else is
display-only text that must never influence authorization, scope or commands.
The parser therefore refuses rather than repairs:

* bodies above 64 KiB, non UTF-8 bytes and a UTF-8 BOM;
* zero, several or out-of-order markers, *any* alternative marker spelling
  (spacing, case, extra version syntax) and marker versions other than ``v1``,
  even when a valid envelope also exists in the display text;
* zero, several or non-canonical fences (the block must open with exactly
  ```` ```json ```` and close with exactly ```` ``` ```` at column 0), stray
  text inside the envelope and trailing content after the closing fence;
* empty fenced blocks and JSON payloads that do not decode to an object.

Diagnostics never interpolate untrusted marker text: an unknown version is
reported with a fixed identifier so a canary placed in the marker cannot reach
an exception string, repr or audit record.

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

# Candidate scanner is deliberately permissive and case-insensitive: it exists
# to *detect* variants (spacing, case, version) so the parser can reject them
# explicitly instead of silently treating a second envelope as display text.
_MARKER_CANDIDATE_RE = re.compile(
    r"<!--\s*(/?)\s*issue-task(?:\s*:\s*([^\s<>]+))?\s*-->",
    re.IGNORECASE,
)

_FENCE_OPEN: Final[str] = "```json"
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
    """Return the JSON text inside the single canonical fenced block."""

    lines = _split_lines(region)
    index = 0
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        raise IntakeError(IntakeReason.FENCE_INVALID, "empty_payload")

    opening = lines[index].rstrip()
    if not opening.startswith("```"):
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_missing")
    if opening != _FENCE_OPEN:
        # Rejects "```JSON", "``` json", "```json extra", "```js", ...
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_marker_form")

    content: list[str] = []
    closing_index: int | None = None
    for position in range(index + 1, len(lines)):
        raw = lines[position]
        stripped = raw.strip()
        if stripped.startswith("```"):
            if raw.rstrip() != _FENCE_CLOSE:
                # A second/nested fence, an indented closing fence or a
                # language suffix on the closing fence: always a rejection.
                raise IntakeError(IntakeReason.FENCE_INVALID, "fence_marker_form")
            closing_index = position
            break
        content.append(raw)
    if closing_index is None:
        raise IntakeError(IntakeReason.FENCE_INVALID, "fence_unterminated")

    for position in range(closing_index + 1, len(lines)):
        if lines[position].strip():
            raise IntakeError(IntakeReason.FENCE_INVALID, "trailing_content_in_envelope")

    payload_text = "\n".join(content).strip("\n")
    if not payload_text.strip():
        raise IntakeError(IntakeReason.FENCE_INVALID, "empty_payload")
    return payload_text


def _scan_markers(text: str) -> tuple[list[re.Match[str]], list[re.Match[str]]]:
    """Reject every non-canonical marker, then split canonical opens/closes.

    A case or spacing variant anywhere in the body is an ``ENVELOPE_INVALID``
    rejection even when a well-formed envelope is also present: otherwise the
    variant would be silently demoted to display text.
    """

    openings: list[re.Match[str]] = []
    closings: list[re.Match[str]] = []
    for candidate in _MARKER_CANDIDATE_RE.finditer(text):
        spelling = candidate.group(0)
        is_close = candidate.group(1) == "/"
        if spelling not in {OPEN_MARKER, CLOSE_MARKER}:
            if not is_close and candidate.group(2) is not None and candidate.group(2).lower() != "v1":
                # Unknown envelope version (the version value itself is never
                # interpolated into the diagnostic).
                raise IntakeError(IntakeReason.SCHEMA_UNKNOWN_VERSION, "envelope_version")
            raise IntakeError(IntakeReason.ENVELOPE_INVALID, "marker_spelling")
        if is_close:
            closings.append(candidate)
        else:
            openings.append(candidate)
    return openings, closings


def parse_issue_body(body: bytes | bytearray | memoryview) -> ParsedEnvelope:
    """Parse the single v1 envelope of an Issue body.

    Raises :class:`IntakeError` with a stable reason for every ambiguity; there
    is no tolerant mode and no partial result.
    """

    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("Issue body must be raw bytes")
    raw = bytes(body)
    if len(raw) > MAX_BODY_BYTES:
        raise IntakeError(IntakeReason.BODY_TOO_LARGE, "body_byte_limit")
    if raw.startswith(_UTF8_BOM):
        raise IntakeError(IntakeReason.BODY_BOM, "utf8_bom")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise IntakeError(IntakeReason.BODY_NOT_UTF8, "utf8_decode") from None

    openings, closings = _scan_markers(text)
    if not openings:
        raise IntakeError(IntakeReason.ENVELOPE_MISSING, "open_marker")
    if len(openings) > 1:
        raise IntakeError(IntakeReason.ENVELOPE_DUPLICATE, "open_marker")
    if not closings:
        raise IntakeError(IntakeReason.ENVELOPE_MISSING, "close_marker")
    if len(closings) > 1:
        raise IntakeError(IntakeReason.ENVELOPE_DUPLICATE, "close_marker")
    opening = openings[0]
    closing = closings[0]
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
