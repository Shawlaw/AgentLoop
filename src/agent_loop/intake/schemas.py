"""Locate, verify and apply the frozen Issue Task v1 schemas (A02).

Threat boundary
---------------
The schemas are a *pinned, read-only* contract snapshot vendored under
``contracts/issue-task/v1/``.  This module never embeds or copies schema text
and never writes to the contract directory.  It fails closed when the snapshot
is missing, tampered with, meta-invalid or uses a ``format`` the installed
validator cannot check: an unchecked ``format`` would silently accept values
the frozen contract declares invalid (for example a malformed ``compare_url``).

``schema_version`` is checked before structural validation so that a future
protocol version produces ``SCHEMA_UNKNOWN_VERSION`` instead of an opaque
property error.

Schema validation only proves the *shape* of untrusted data.  Authorization,
provenance and scope decisions are made by
:mod:`agent_loop.intake.authorization` / :mod:`agent_loop.intake.identity`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Mapping
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from .errors import IntakeError, IntakeReason
from .strictjson import loads_strict, sha256_hex

__all__ = [
    "ContractSchemas",
    "SUPPORTED_SCHEMA_VERSION",
    "contract_dir_default",
    "load_contract_schemas",
    "validate_state",
    "validate_task",
    "validate_verdict",
    "verify_contract_integrity",
]

#: The only schema version this consumer accepts.
SUPPORTED_SCHEMA_VERSION: Final[str] = "1.0.0"

SCHEMA_FILES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "task": "task.schema.json",
        "state": "state.schema.json",
        "verdict": "verdict.schema.json",
    }
)

_CONTRACT_SUBPATH: Final[tuple[str, str, str]] = ("contracts", "issue-task", "v1")
_CHECKSUMS_NAME: Final[str] = "SHA256SUMS"

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*$")
_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def contract_dir_default() -> Path:
    """Return the contract directory of the checked-out repository.

    Resolution is by file location (``<repo>/src/agent_loop/intake/schemas.py``)
    so an installed package that no longer ships the snapshot fails closed
    instead of validating against a guessed path.
    """

    return Path(__file__).resolve().parents[3].joinpath(*_CONTRACT_SUBPATH)


def _check_uri(value: object) -> bool:
    """RFC 3986 absolute-URI check used for the ``uri`` schema format.

    The installed ``jsonschema`` build has no ``uri`` checker (its optional
    RFC 3986/RFC 3987 helpers are absent), so the frozen schema's declared
    format would otherwise be ignored.  This checker is minimal but strict:
    a scheme token is mandatory, whitespace/control characters are rejected and
    percent escapes must be well formed.
    """

    if not isinstance(value, str):
        return True
    if not value or len(value) > 2048:
        return False
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        # ``urlsplit`` raises for malformed authority components such as an
        # unterminated IPv6 literal; an unparseable URI is simply invalid.
        return False
    if not parts.scheme or not _SCHEME_RE.match(parts.scheme):
        return False
    if parts.scheme.lower() in {"http", "https"} and not parts.netloc:
        return False
    if _PERCENT_RE.search(value):
        return False
    return True


def _check_datetime(value: object) -> bool:
    """RFC 3339 ``date-time`` check used by the ``date-time`` schema format."""

    if not isinstance(value, str):
        return True
    if not _DATETIME_RE.match(value):
        return False
    normalized = value
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def _build_format_checker() -> FormatChecker:
    """Build an isolated checker with the formats the frozen contract uses.

    ``FormatChecker`` instances copy the class-level registry, so registering
    here does not mutate global state.
    """

    checker = FormatChecker()
    checker.checkers["uri"] = (_check_uri, ())
    checker.checkers["date-time"] = (_check_datetime, ())
    return checker


#: Built once at import time and treated as immutable afterwards.
_FORMAT_CHECKER: Final[FormatChecker] = _build_format_checker()


@dataclass(frozen=True)
class ContractSchemas:
    """Immutable, checksum-verified snapshot of the three frozen schemas."""

    contract_dir: Path
    task: Mapping[str, Any]
    state: Mapping[str, Any]
    verdict: Mapping[str, Any]

    def schema_for(self, kind: str) -> Mapping[str, Any]:
        try:
            return {
                "task": self.task,
                "state": self.state,
                "verdict": self.verdict,
            }[kind]
        except KeyError:  # pragma: no cover - defensive
            raise ValueError(f"unknown schema kind {kind!r}") from None


def _parse_checksums(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        if not name:
            raise IntakeError(IntakeReason.SCHEMA_INVALID, "checksums_malformed")
        name = name.lstrip("*")
        if not _SHA256_RE.match(digest):
            raise IntakeError(IntakeReason.SCHEMA_INVALID, "checksums_malformed")
        entries[name] = digest
    return entries


def verify_contract_integrity(contract_dir: Path | str | None = None) -> tuple[str, ...]:
    """Verify the three schema files against the pinned ``SHA256SUMS``.

    Returns the verified file names.  A missing checksum file is treated as
    "cannot prove the snapshot" (``SCHEMA_UNAVAILABLE``); a digest mismatch is
    ``SCHEMA_INVALID``.  Both are fail-closed.
    """

    directory = Path(contract_dir) if contract_dir is not None else contract_dir_default()
    checksums_path = directory / _CHECKSUMS_NAME
    if not directory.is_dir():
        raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, "contract_dir_missing")
    if not checksums_path.is_file():
        raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, "checksums_missing")
    try:
        text = checksums_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, "checksums_unreadable") from None
    entries = _parse_checksums(text)
    verified: list[str] = []
    for file_name in SCHEMA_FILES.values():
        expected = entries.get(file_name)
        path = directory / file_name
        if expected is None:
            raise IntakeError(IntakeReason.SCHEMA_INVALID, f"checksum_absent_{file_name}")
        if not path.is_file():
            raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, f"schema_missing_{file_name}")
        try:
            actual = sha256_hex(path.read_bytes())
        except OSError:
            raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, f"schema_unreadable_{file_name}") from None
        if actual != expected:
            raise IntakeError(IntakeReason.SCHEMA_INVALID, f"checksum_mismatch_{file_name}")
        verified.append(file_name)
    return tuple(verified)


def _collect_formats(value: Any, found: set[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "format" and isinstance(item, str):
                found.add(item)
            else:
                _collect_formats(item, found)
    elif isinstance(value, list):
        for item in value:
            _collect_formats(item, found)


def load_contract_schemas(contract_dir: Path | str | None = None) -> ContractSchemas:
    """Load and checksum-verify the frozen schemas; raise on any deviation.

    Reading happens on every call: there is no module-level mutable cache, and a
    replaced snapshot is therefore detected immediately instead of surviving in
    process memory.
    """

    directory = Path(contract_dir) if contract_dir is not None else contract_dir_default()
    verify_contract_integrity(directory)
    loaded: dict[str, Mapping[str, Any]] = {}
    for kind, file_name in SCHEMA_FILES.items():
        path = directory / file_name
        try:
            raw = path.read_bytes()
        except OSError:
            raise IntakeError(IntakeReason.SCHEMA_UNAVAILABLE, f"schema_unreadable_{file_name}") from None
        try:
            schema = loads_strict(raw)
        except IntakeError:
            raise
        if not isinstance(schema, dict):
            raise IntakeError(IntakeReason.SCHEMA_INVALID, f"schema_not_object_{file_name}")
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError:
            raise IntakeError(IntakeReason.SCHEMA_INVALID, f"schema_meta_invalid_{file_name}") from None
        formats: set[str] = set()
        _collect_formats(schema, formats)
        unchecked = sorted(formats - set(_FORMAT_CHECKER.checkers))
        if unchecked:
            # Fail closed: an unchecked ``format`` would silently widen the
            # contract (e.g. accept a malformed compare_url).
            raise IntakeError(
                IntakeReason.SCHEMA_INVALID,
                "format_unchecked_" + ",".join(unchecked),
            )
        loaded[kind] = MappingProxyType(schema)

    return ContractSchemas(
        contract_dir=directory,
        task=loaded["task"],
        state=loaded["state"],
        verdict=loaded["verdict"],
    )


def _json_path(error: Any) -> str:
    path = getattr(error, "json_path", None)
    if isinstance(path, str) and path:
        return path
    parts = [str(component) for component in getattr(error, "absolute_path", ())]
    return "$" + "".join(f".{part}" for part in parts) if parts else "$"


def _validate(kind: str, obj: Any, contract_dir: Path | str | None) -> None:
    if kind not in SCHEMA_FILES:
        raise ValueError(f"unknown schema kind {kind!r}")
    schemas = load_contract_schemas(contract_dir)
    if not isinstance(obj, Mapping):
        raise IntakeError(IntakeReason.SCHEMA_INVALID, "not_an_object")
    version = obj.get("schema_version")
    if version is None:
        raise IntakeError(IntakeReason.SCHEMA_INVALID, "schema_version_missing")
    if not isinstance(version, str):
        raise IntakeError(IntakeReason.SCHEMA_INVALID, "schema_version_type")
    if version != SUPPORTED_SCHEMA_VERSION:
        raise IntakeError(IntakeReason.SCHEMA_UNKNOWN_VERSION, f"version_{version}")
    validator = Draft202012Validator(schemas.schema_for(kind), format_checker=_FORMAT_CHECKER)
    try:
        errors = sorted(
            validator.iter_errors(obj),
            key=lambda error: (len(error.absolute_path), tuple(str(p) for p in error.absolute_path)),
        )
    except Exception as exc:  # pragma: no cover - validator guards its own types
        raise IntakeError(IntakeReason.SCHEMA_INVALID, f"validator_{type(exc).__name__}") from None
    if errors:
        first = errors[0]
        raise IntakeError(
            IntakeReason.SCHEMA_INVALID,
            f"{_json_path(first)}:{first.validator}",
        )


def validate_task(obj: Any, *, contract_dir: Path | str | None = None) -> None:
    """Validate an untrusted task object against the frozen ``task`` schema."""

    _validate("task", obj, contract_dir)


def validate_state(obj: Any, *, contract_dir: Path | str | None = None) -> None:
    """Validate an untrusted state snapshot against the frozen ``state`` schema."""

    _validate("state", obj, contract_dir)


def validate_verdict(obj: Any, *, contract_dir: Path | str | None = None) -> None:
    """Validate an untrusted verdict object against the frozen ``verdict`` schema."""

    _validate("verdict", obj, contract_dir)
