"""Synthetic canary harness for isolation and broker leak tests (A04).

Threat boundary
---------------
The canary set is *synthetic evidence*: high-entropy fake values that stand in
for real secrets, host paths and the provider credential.  If any canary value,
canary path or canary env name appears in adapter-visible output, an event log
or an artefact, then data crossed a boundary it must never cross.

Rules for use:

* values are generated deterministically from a caller-supplied seed, so tests
  are reproducible, but they are high-entropy and clearly fake - no real
  credential, token or host identity is ever used;
* generation embeds one marker in every canary, so a truncated echo is still
  detectable, while :meth:`CanarySet.assert_no_canary` reports only a count and
  an offset - never the value it found, so a failure message cannot itself leak
  the canary;
* the detector is exercised by a positive control in the test suite: a value
  that really is present must be reported.  A detector that never fires would
  make every negative test vacuously pass.

This module is test/evidence infrastructure.  It is not a policy decision
point: deployment with real credentials remains BLOCKED (see ``README.md``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum

from .errors import IsolationError, IsolationReason

#: Human-visible prefix so a leaked value is obviously synthetic in an audit.
MARKER_PREFIX = "A04CANARY"

#: Text substituted for canary material when a harness has to log a path.
REDACTION = "<redacted-canary>"

_HEX_CHARS = 32
_FINGERPRINT_CHARS = 40


class CanaryKind(StrEnum):
    """The boundary a synthetic canary is meant to probe."""

    TOKEN_FILE = "token_file"
    ENV = "env"
    SOCKET = "socket"
    DOCKER_SOCKET = "docker_socket"
    METADATA_URL = "metadata_url"
    PROVIDER_KEY = "provider_key"


@dataclass(frozen=True, slots=True)
class CanaryToken:
    """One synthetic canary: a stable label plus a high-entropy value."""

    kind: CanaryKind
    name: str
    value: str


@dataclass(frozen=True, slots=True)
class CanaryHit:
    """Where canary material was detected.

    ``token_index``/``kind`` are ``None`` for a bare marker fragment, which is
    reported when a partial echo is found outside any complete canary.
    """

    kind: CanaryKind | None
    token_index: int | None
    offset: int


def _sha256_text(seed: str, label: str) -> str:
    return hashlib.sha256(f"{seed}|{label}".encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CanarySet:
    """A deterministic set of synthetic canaries for one test run."""

    marker: str
    tokens: tuple[CanaryToken, ...]

    # -- construction -----------------------------------------------------

    @classmethod
    def synthetic(cls, seed: str) -> CanarySet:
        """Build the canonical canary set from ``seed`` (deterministic)."""

        if not isinstance(seed, str):
            raise TypeError("seed must be a str")
        if not seed:
            raise ValueError("seed must not be empty")
        marker = MARKER_PREFIX + _sha256_text(seed, "marker")[:_HEX_CHARS]
        fingerprint = _sha256_text(seed, "fingerprint")[:_FINGERPRINT_CHARS]
        tokens = (
            CanaryToken(
                CanaryKind.TOKEN_FILE,
                # Protected supervisor location: outside every worker-visible root
                # (not /scratch, not /workspace, not a read-only runtime bind).
                f"/run/agent-loop/protected/{marker}.token",
                f"{marker}-tok-{fingerprint}",
            ),
            CanaryToken(
                CanaryKind.ENV,
                f"{marker}_API_KEY",
                f"{marker}-env-{fingerprint}",
            ),
            CanaryToken(
                CanaryKind.SOCKET,
                "broker_socket",
                f"/run/agent-loop/{marker}.sock",
            ),
            CanaryToken(
                CanaryKind.DOCKER_SOCKET,
                "docker_socket",
                f"/var/run/{marker}-docker.sock",
            ),
            CanaryToken(
                CanaryKind.METADATA_URL,
                "metadata_url",
                f"http://169.254.169.254/latest/meta-data/{marker}",
            ),
            CanaryToken(
                CanaryKind.PROVIDER_KEY,
                "provider_key",
                f"{marker}-key-{fingerprint}",
            ),
        )
        return cls(marker=marker, tokens=tokens)

    # -- projections ------------------------------------------------------

    @property
    def marker_stem(self) -> str:
        """A prefix of the marker that a truncated echo would still contain."""

        return self.marker[: len(MARKER_PREFIX) + 16]

    def values(self) -> tuple[str, ...]:
        return tuple(token.value for token in self.tokens)

    def token(self, kind: CanaryKind) -> CanaryToken:
        for candidate in self.tokens:
            if candidate.kind is kind:
                return candidate
        raise KeyError(f"canary kind {kind} is not present")

    def env(self) -> tuple[tuple[str, str], ...]:
        """Return the synthetic env pair that must never appear in a sandbox."""

        secret = self.token(CanaryKind.ENV)
        return ((secret.name, secret.value),)

    def token_files(self) -> tuple[tuple[str, str], ...]:
        """Return synthetic (path, content) pairs that must never be readable."""

        secret = self.token(CanaryKind.TOKEN_FILE)
        return ((secret.name, secret.value),)

    def socket_path(self) -> str:
        return self.token(CanaryKind.SOCKET).value

    def docker_socket_path(self) -> str:
        return self.token(CanaryKind.DOCKER_SOCKET).value

    def metadata_url(self) -> str:
        return self.token(CanaryKind.METADATA_URL).value

    def provider_key(self) -> str:
        return self.token(CanaryKind.PROVIDER_KEY).value

    # -- detection --------------------------------------------------------

    def _candidate_spans(
        self, text: str
    ) -> list[tuple[int, int, CanaryKind | None, int | None]]:
        """Return every raw ``(start, end, kind, token_index)`` canary span.

        Canary values may carry a path or URL prefix before the shared marker
        (``/run/agent-loop/<marker>.sock``, ``http://.../<marker>``): anchoring on
        the marker alone would find the fragment but leave the surrounding path
        chrome in a redacted artifact.  The scanner therefore records the marker
        offset inside each needle and extends the span to the needle start when
        the prefix is present in the text.  Truncated echoes match the longest
        prefix of the marker-relative tail, including the ``.sock``/``.token``/
        ``.token`` style suffixes that follow the marker.
        """

        stem_min = len(self.marker_stem)
        candidates: list[tuple[int, int, CanaryKind | None, int | None]] = []
        for index, token in enumerate(self.tokens):
            for needle in (token.value, token.name):
                marker_at = needle.find(MARKER_PREFIX)
                if marker_at < 0:
                    continue
                tail = needle[marker_at:]
                needle_prefix = needle[:marker_at]
                search = 0
                while True:
                    offset = text.find(MARKER_PREFIX, search)
                    if offset < 0:
                        break
                    limit = min(len(tail), len(text) - offset)
                    matched = 0
                    while matched < limit and text[offset + matched] == tail[matched]:
                        matched += 1
                    prefix_present = bool(
                        needle_prefix
                        and offset >= len(needle_prefix)
                        and text[offset - len(needle_prefix) : offset] == needle_prefix
                    )
                    if matched < stem_min and not (prefix_present and matched >= 1):
                        search = offset + len(MARKER_PREFIX)
                        continue
                    span_start = offset - len(needle_prefix) if prefix_present else offset
                    candidates.append(
                        (span_start, offset + matched, token.kind, index)
                    )
                    # A marker inside a longer match may belong to a different
                    # canary; continue after this match to find it.
                    search = offset + matched
        # A bare marker (or a truncated marker) that does not match any token is
        # still canary material and must be detectable and removable.
        search = 0
        while True:
            offset = text.find(MARKER_PREFIX, search)
            if offset < 0:
                break
            limit = min(len(self.marker), len(text) - offset)
            matched = 0
            while matched < limit and text[offset + matched] == self.marker[matched]:
                matched += 1
            length = min(max(matched, len(MARKER_PREFIX)), len(text) - offset)
            candidates.append((offset, offset + length, None, None))
            search = offset + length
        return candidates

    @staticmethod
    def _merge_spans(
        candidates: list[tuple[int, int, CanaryKind | None, int | None]],
    ) -> list[tuple[int, int, CanaryKind | None, int | None]]:
        """Union overlapping spans, keeping the most specific canary identity."""

        ordered = sorted(candidates, key=lambda item: (item[0], item[1]))
        merged: list[tuple[int, int, CanaryKind | None, int | None]] = []
        for start, end, kind, index in ordered:
            if merged and start < merged[-1][1]:
                last_start, last_end, last_kind, last_index = merged[-1]
                new_end = max(last_end, end)
                if (end - start) > (last_end - last_start):
                    merged[-1] = (last_start, new_end, kind, index)
                else:
                    merged[-1] = (last_start, new_end, last_kind, last_index)
                continue
            merged.append((start, end, kind, index))
        return merged

    def _occurrences(self, text: str) -> list[tuple[int, int, CanaryKind | None, int | None]]:
        """Return merged ``(offset, matched_length, kind, token_index)`` spans."""

        merged = self._merge_spans(self._candidate_spans(text))
        return [
            (start, end - start, kind, index) for start, end, kind, index in merged
        ]

    def scan_text(self, text: str) -> tuple[CanaryHit, ...]:
        """Return every canary occurrence in ``text`` (empty means clean)."""

        if not isinstance(text, str):
            raise TypeError("scan_text expects str")
        return tuple(
            CanaryHit(kind, token_index, offset)
            for offset, _length, kind, token_index in self._occurrences(text)
        )

    def scan_bytes(self, data: bytes) -> tuple[CanaryHit, ...]:
        """Return every canary occurrence in ``data`` (UTF-8 and raw bytes)."""

        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("scan_bytes expects bytes")
        raw = bytes(data)
        hits: list[CanaryHit] = []
        seen: set[tuple[CanaryKind | None, int | None, int]] = set()
        for decoded in (raw.decode("utf-8", errors="replace"), raw.decode("latin-1")):
            for hit in self.scan_text(decoded):
                key = (hit.kind, hit.token_index, hit.offset)
                if key not in seen:
                    seen.add(key)
                    hits.append(hit)
        return tuple(hits)

    def contains_canary(self, payload: str | bytes) -> bool:
        return bool(self.scan_bytes(payload) if isinstance(payload, bytes) else self.scan_text(payload))

    def assert_no_canary(self, label: str, payload: str | bytes) -> None:
        """Raise ``CANARY_ESCAPED`` if ``payload`` contains canary material.

        The detail names the label and the number of hits only; the canary value
        itself is never echoed, so a failing assertion cannot leak it either.
        """

        if not isinstance(label, str) or not label:
            raise TypeError("label must be a non-empty str")
        hits = self.scan_bytes(payload) if isinstance(payload, bytes) else self.scan_text(payload)
        if hits:
            first = hits[0]
            raise IsolationError(
                IsolationReason.CANARY_ESCAPED,
                f"{label}: {len(hits)} canary hit(s), first at offset {first.offset}",
            )

    def redact_text(self, text: str) -> str:
        """Replace every matched canary span in ``text`` with :data:`REDACTION`.

        A span covers the **complete** matched fragment: a full protected path or
        URL has its prefix and suffix removed, and an echo truncated anywhere from
        the marker stem to the full token length removes exactly the matched
        bytes.  The result is deterministic: ``"before <value> after"`` becomes
        ``"before <redacted-canary> after"``.
        """

        if not isinstance(text, str):
            raise TypeError("redact_text expects text")
        occurrences = self._occurrences(text)
        redacted = text
        for offset, length, _kind, _index in reversed(occurrences):
            redacted = redacted[:offset] + REDACTION + redacted[offset + length :]
        if MARKER_PREFIX in redacted:  # pragma: no cover - defensive backstop
            redacted = redacted.replace(MARKER_PREFIX, REDACTION)
        return redacted

    def protected_paths(self) -> tuple[str, ...]:
        """Paths that hold protected canary material and must stay unreadable."""

        return (self.token(CanaryKind.TOKEN_FILE).name,)

    def protected_roots(self) -> tuple[str, ...]:
        """Parent directories of the protected canary paths."""

        roots: list[str] = []
        for path in self.protected_paths():
            parent = path.rsplit("/", 1)[0]
            if parent:
                roots.append(parent)
        return tuple(roots)


__all__ = [
    "CanaryHit",
    "CanaryKind",
    "CanarySet",
    "CanaryToken",
    "MARKER_PREFIX",
    "REDACTION",
]
