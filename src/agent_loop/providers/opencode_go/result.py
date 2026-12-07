"""Strict parsing of the machine-readable task result returned by the provider.

Threat boundary
---------------
The result body is untrusted model/provider output.  It is decoded with the
strict JSON loader (duplicate keys, non-finite numbers and oversize rejected),
then validated against an exact field set.  Paths in ``files_changed`` are
metadata only - this adapter never writes files - but they are still checked
for absolute paths, ``..`` segments, backslashes, control characters and
trailing whitespace so a later A05/A08 stage cannot inherit an ambiguous path.

The session id in the result must equal the session used for the request;
a mismatch is a protocol violation rather than a retryable condition.  Error
details never echo field values.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Final

from ._json import MAX_RESULT_BYTES, JsonRejected, strict_load_object
from .errors import ConfigInvalid, ProtocolViolation
from .session import SessionId
from .usage import UsageSnapshot

MAX_SUMMARY_CHARS: Final = 4000
MAX_FILES_CHANGED: Final = 200
MAX_PATH_CHARS: Final = 400
MAX_MODEL_CHARS: Final = 256
MAX_SESSION_CHARS: Final = 128

_RESULT_KEYS: Final = frozenset(
    {"status", "summary", "files_changed", "usage", "model", "session_id"}
)
_RESULT_KEYS_WITHOUT_USAGE: Final = frozenset(
    {"status", "summary", "files_changed", "model", "session_id"}
)
#: Public name used by the client's missing-usage fallback.
RESULT_KEYS_WITHOUT_USAGE: Final = _RESULT_KEYS_WITHOUT_USAGE


class TaskStatus(str, Enum):
    """Terminal status reported by the worker task."""

    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


def _is_printable(text: str) -> bool:
    for char in text:
        code = ord(char)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return False
        if 0xD800 <= code <= 0xDFFF:
            return False
    return True


def _normalize_status(value: object) -> TaskStatus:
    if isinstance(value, TaskStatus):
        return value
    if isinstance(value, str):
        try:
            return TaskStatus(value)
        except ValueError:
            raise ConfigInvalid("status:value") from None
    raise ConfigInvalid("status:type")


def _normalize_summary(value: object) -> str:
    if not isinstance(value, str):
        raise ConfigInvalid("summary:type")
    if len(value) > MAX_SUMMARY_CHARS:
        raise ConfigInvalid("summary:length")
    if not _is_printable(value):
        raise ConfigInvalid("summary:charset")
    return value


def _normalize_files_changed(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (tuple, list)):
        raise ConfigInvalid("files_changed:type")
    if len(value) > MAX_FILES_CHANGED:
        raise ConfigInvalid("files_changed:length")
    files: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ConfigInvalid("files_changed:entry")
        if len(item) > MAX_PATH_CHARS:
            raise ConfigInvalid("files_changed:entry_length")
        if item != item.strip():
            raise ConfigInvalid("files_changed:entry_whitespace")
        if "\\" in item:
            raise ConfigInvalid("files_changed:entry_backslash")
        if item.startswith("/"):
            raise ConfigInvalid("files_changed:entry_absolute")
        if ":" in item:
            raise ConfigInvalid("files_changed:entry_colon")
        if not _is_printable(item):
            raise ConfigInvalid("files_changed:entry_charset")
        if any(segment in {"", ".", ".."} for segment in item.split("/")):
            raise ConfigInvalid("files_changed:entry_segment")
        files.append(item)
    if len(set(files)) != len(files):
        raise ConfigInvalid("files_changed:duplicate")
    return tuple(files)


def _normalize_model(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_MODEL_CHARS:
        raise ConfigInvalid("model:type")
    if not _is_printable(value):
        raise ConfigInvalid("model:charset")
    return value


def _normalize_session_id(value: object) -> str:
    try:
        return SessionId.coerce(value).value
    except ConfigInvalid:
        raise ConfigInvalid("session_id:format") from None


@dataclass(frozen=True, slots=True)
class TaskResult:
    """Validated terminal result of one provider run."""

    status: TaskStatus
    summary: str
    files_changed: tuple[str, ...]
    usage: UsageSnapshot
    model: str
    session_id: str

    def __post_init__(self) -> None:
        status = _normalize_status(self.status)
        summary = _normalize_summary(self.summary)
        files_changed = _normalize_files_changed(self.files_changed)
        if not isinstance(self.usage, UsageSnapshot):
            raise ConfigInvalid("usage:type")
        model = _normalize_model(self.model)
        session_id = _normalize_session_id(self.session_id)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "summary", summary)
        object.__setattr__(self, "files_changed", files_changed)
        object.__setattr__(self, "model", model)
        object.__setattr__(self, "session_id", session_id)

    def __repr__(self) -> str:
        # Metadata only: summary text may echo provider-side material and the
        # session identifier is correlation data, so neither is rendered.
        return (
            "TaskResult("
            f"status={self.status.value},"
            f"model_chars={len(self.model)},"
            f"summary_chars={len(self.summary)},"
            f"files_changed={len(self.files_changed)},"
            f"usage_windows={len(self.usage.windows)}"
            ")"
        )

    @classmethod
    def from_object(
        cls, obj: object, *, expected_session: SessionId | str
    ) -> TaskResult:
        """Validate an already-decoded result object against the expected session."""

        expected = SessionId.coerce(expected_session)
        if not isinstance(obj, dict):
            raise ProtocolViolation("result.object_required")
        if set(obj.keys()) != _RESULT_KEYS:
            raise ProtocolViolation("result.fields")
        usage = UsageSnapshot.from_object(obj["usage"], source="result.usage")
        try:
            result = cls(
                status=obj["status"],  # type: ignore[arg-type]
                summary=obj["summary"],  # type: ignore[arg-type]
                files_changed=obj["files_changed"],  # type: ignore[arg-type]
                usage=usage,
                model=obj["model"],  # type: ignore[arg-type]
                session_id=obj["session_id"],  # type: ignore[arg-type]
            )
        except ConfigInvalid as exc:
            raise ProtocolViolation(f"result.{exc.detail}") from None
        if result.session_id != expected.value:
            raise ProtocolViolation("session.mismatch")
        return result

    @classmethod
    def validate_fields_without_usage(
        cls, obj: object, *, expected_session: SessionId | str
    ) -> str:
        """Validate every non-usage result field; returns the validated model.

        Used by the client's missing-usage fallback so that an invalid status,
        summary, file list, model or session cannot be relabeled as
        ``UNKNOWN_USAGE``.
        """

        expected = SessionId.coerce(expected_session)
        if not isinstance(obj, Mapping):
            raise ProtocolViolation("result.object_required")
        if set(obj.keys()) != _RESULT_KEYS_WITHOUT_USAGE:
            raise ProtocolViolation("result.fields")
        try:
            _normalize_status(obj["status"])
            _normalize_summary(obj["summary"])
            _normalize_files_changed(obj["files_changed"])
            model = _normalize_model(obj["model"])
            session_id = _normalize_session_id(obj["session_id"])
        except ConfigInvalid as exc:
            raise ProtocolViolation(f"result.{exc.detail}") from None
        if session_id != expected.value:
            raise ProtocolViolation("session.mismatch")
        return model

    @classmethod
    def parse(
        cls,
        payload: str | bytes | bytearray,
        expected_session: SessionId | str,
        *,
        max_bytes: int = MAX_RESULT_BYTES,
    ) -> TaskResult:
        """Strictly decode a task result from untrusted provider bytes/text."""

        try:
            data = strict_load_object(payload, max_bytes=max_bytes)
        except JsonRejected as exc:
            raise ProtocolViolation(f"result.{exc.detail}") from None
        return cls.from_object(data, expected_session=expected_session)


__all__ = [
    "MAX_SUMMARY_CHARS",
    "MAX_FILES_CHANGED",
    "MAX_PATH_CHARS",
    "RESULT_KEYS_WITHOUT_USAGE",
    "TaskStatus",
    "TaskResult",
]
