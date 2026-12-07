"""CLI pin, allowlists and bounded limits for the OpenCode Go adapter.

Threat boundary
---------------
``PIN.json`` is the only description of what the adapter is allowed to talk
to.  It is loaded from a file that must be reviewed like code: origins and
models are exact-match allowlists, and every numeric limit is bounded so a
tampered pin cannot crank timeouts or buffers up to unlimited values.

The file carries *no* credentials and *no* fabricated facts.  While
``status`` is ``UNVERIFIED`` the pin is inert: :meth:`ProviderPin.require_verified`
raises :class:`LiveExecutionBlocked`, which both live entry points (client and
broker transport) call before touching the network.

The parser fails closed on duplicate JSON keys, unknown keys, missing keys,
non-canonical SHA-256 values, non-HTTPS origins, empty or malformed
allowlists, booleans smuggled into integer fields and out-of-range limits.
"""

from __future__ import annotations

import math
import pathlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final
from urllib.parse import urlsplit

from ._json import MAX_PIN_BYTES, JsonRejected, strict_load_object
from .errors import ConfigInvalid, LiveExecutionBlocked, ModelNotAllowed

_PIN_KEYS: Final = frozenset(
    {
        "status",
        "reason",
        "cli_version",
        "cli_sha256",
        "cli_source",
        "model_allowlist",
        "allowed_origins",
        "connect_timeout_s",
        "max_total_s",
        "max_request_bytes",
        "max_response_bytes",
    }
)

CONNECT_TIMEOUT_MIN_S: Final = 0.1
CONNECT_TIMEOUT_MAX_S: Final = 60.0
MAX_TOTAL_MIN_S: Final = 1.0
MAX_TOTAL_MAX_S: Final = 3600.0
MAX_REQUEST_BYTES_MIN: Final = 1
MAX_REQUEST_BYTES_MAX: Final = 4 * 1024 * 1024
MAX_RESPONSE_BYTES_MIN: Final = 1
MAX_RESPONSE_BYTES_MAX: Final = 16 * 1024 * 1024
MAX_MODELS: Final = 32
MAX_ORIGINS: Final = 8
MAX_VERSION_CHARS: Final = 64
MAX_REASON_CHARS: Final = 500
MAX_URL_CHARS: Final = 512

_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_MODEL_RE: Final = re.compile(r"^opencode-go/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ASCII_PORT_RE: Final = re.compile(r"^[0-9]{1,5}$")
_HOST_LABEL: Final = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE: Final = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")


class PinStatus(str, Enum):
    """Whether the CLI identity and wire protocol have been verified."""

    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"


def _is_printable(text: str) -> bool:
    for char in text:
        code = ord(char)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return False
        if 0xD800 <= code <= 0xDFFF:
            return False
    return True


def _require_text(
    value: object,
    name: str,
    *,
    min_len: int = 1,
    max_len: int,
    allow_whitespace_edges: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ConfigInvalid(f"field.{name}:type")
    if not min_len <= len(value) <= max_len:
        raise ConfigInvalid(f"field.{name}:length")
    if not _is_printable(value):
        raise ConfigInvalid(f"field.{name}:charset")
    if not allow_whitespace_edges and value != value.strip():
        raise ConfigInvalid(f"field.{name}:whitespace")
    return value


def _normalize_origin(value: object, name: str) -> str:
    text = _require_text(value, name, max_len=MAX_URL_CHARS)
    if not text.startswith("https://"):
        raise ConfigInvalid(f"field.{name}:tls")
    rest = text[len("https://") :]
    if any(char in rest for char in "/?#@") or " " in rest:
        raise ConfigInvalid(f"field.{name}:shape")
    host, separator, port = rest.partition(":")
    if len(host) > 253 or not _HOST_RE.fullmatch(host):
        raise ConfigInvalid(f"field.{name}:host")
    if separator:
        # ASCII digits only: Unicode digits pass ``str.isdigit`` but either
        # fail ``int`` (superscripts) or normalize silently (Arabic-Indic).
        if not _ASCII_PORT_RE.fullmatch(port):
            raise ConfigInvalid(f"field.{name}:port")
        port_number = int(port)
        if not 1 <= port_number <= 65535 or str(port_number) != port:
            raise ConfigInvalid(f"field.{name}:port")
        return f"https://{host}:{port_number}"
    return f"https://{host}"


def _normalize_source(value: object, name: str) -> str:
    text = _require_text(value, name, max_len=MAX_URL_CHARS)
    try:
        parts = urlsplit(text)
    except ValueError:
        raise ConfigInvalid(f"field.{name}:shape") from None
    if parts.scheme != "https":
        raise ConfigInvalid(f"field.{name}:tls")
    if "@" in parts.netloc:
        raise ConfigInvalid(f"field.{name}:userinfo")
    if parts.fragment:
        raise ConfigInvalid(f"field.{name}:fragment")
    if not parts.hostname:
        raise ConfigInvalid(f"field.{name}:host")
    if len(parts.hostname) > 253 or not _HOST_RE.fullmatch(parts.hostname):
        raise ConfigInvalid(f"field.{name}:host")
    authority = parts.netloc
    if ":" in authority:
        port_text = authority.rsplit(":", 1)[1]
        if not _ASCII_PORT_RE.fullmatch(port_text):
            raise ConfigInvalid(f"field.{name}:port")
        port_number = int(port_text)
        if not 1 <= port_number <= 65535 or str(port_number) != port_text:
            raise ConfigInvalid(f"field.{name}:port")
    return text


def _normalize_sequence(
    value: object,
    name: str,
    *,
    minimum: int,
    maximum: int,
    item_normalizer: Any,
) -> tuple[str, ...]:
    # Only JSON arrays (lists) and tuples are accepted; generators/sets would
    # make allowlist order (and therefore ``primary_origin``) nondeterministic.
    if not isinstance(value, (list, tuple)):
        raise ConfigInvalid(f"field.{name}:type")
    items = list(value)
    if not minimum <= len(items) <= maximum:
        raise ConfigInvalid(f"field.{name}:length")
    normalized: list[str] = []
    for item in items:
        normalized.append(item_normalizer(item, name))
    if len(set(normalized)) != len(normalized):
        raise ConfigInvalid(f"field.{name}:duplicate")
    return tuple(normalized)


def _normalize_model(value: object, name: str) -> str:
    if not isinstance(value, str) or not _MODEL_RE.fullmatch(value):
        raise ConfigInvalid(f"field.{name}:shape")
    return value


def _bounded_int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigInvalid(f"field.{name}:type")
    if not low <= value <= high:
        raise ConfigInvalid(f"field.{name}:range")
    return value


def _bounded_seconds(value: object, name: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigInvalid(f"field.{name}:type")
    try:
        number = float(value)
    except (OverflowError, ValueError):
        raise ConfigInvalid(f"field.{name}:range") from None
    if not math.isfinite(number):
        raise ConfigInvalid(f"field.{name}:non_finite")
    if not low <= number <= high:
        raise ConfigInvalid(f"field.{name}:range")
    return number


@dataclass(frozen=True, slots=True)
class ProviderPin:
    """Immutable, validated description of the approved provider surface."""

    status: PinStatus
    reason: str | None
    cli_version: str | None
    cli_sha256: str | None
    cli_source: str
    model_allowlist: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    connect_timeout_s: float
    max_total_s: float
    max_request_bytes: int
    max_response_bytes: int

    def __post_init__(self) -> None:
        status = self.status
        if isinstance(status, str):
            try:
                status = PinStatus(status)
            except ValueError:
                raise ConfigInvalid("field.status:value") from None
        if not isinstance(status, PinStatus):
            raise ConfigInvalid("field.status:type")
        object.__setattr__(self, "status", status)

        if self.reason is None:
            reason: str | None = None
        else:
            reason = _require_text(
                self.reason,
                "reason",
                min_len=1,
                max_len=MAX_REASON_CHARS,
                allow_whitespace_edges=True,
            )

        if self.cli_version is None:
            version: str | None = None
        else:
            version = _require_text(self.cli_version, "cli_version", max_len=MAX_VERSION_CHARS)

        if self.cli_sha256 is None:
            sha: str | None = None
        else:
            if not isinstance(self.cli_sha256, str) or not _SHA256_RE.fullmatch(self.cli_sha256):
                raise ConfigInvalid("field.cli_sha256:shape")
            sha = self.cli_sha256

        source = _normalize_source(self.cli_source, "cli_source")
        models = _normalize_sequence(
            self.model_allowlist,
            "model_allowlist",
            minimum=1,
            maximum=MAX_MODELS,
            item_normalizer=_normalize_model,
        )
        origins = _normalize_sequence(
            self.allowed_origins,
            "allowed_origins",
            minimum=1,
            maximum=MAX_ORIGINS,
            item_normalizer=_normalize_origin,
        )
        connect_timeout = _bounded_seconds(
            self.connect_timeout_s,
            "connect_timeout_s",
            CONNECT_TIMEOUT_MIN_S,
            CONNECT_TIMEOUT_MAX_S,
        )
        max_total = _bounded_seconds(
            self.max_total_s, "max_total_s", MAX_TOTAL_MIN_S, MAX_TOTAL_MAX_S
        )
        if connect_timeout > max_total:
            raise ConfigInvalid("field.connect_timeout_s:exceeds_total")
        max_request = _bounded_int(
            self.max_request_bytes,
            "max_request_bytes",
            MAX_REQUEST_BYTES_MIN,
            MAX_REQUEST_BYTES_MAX,
        )
        max_response = _bounded_int(
            self.max_response_bytes,
            "max_response_bytes",
            MAX_RESPONSE_BYTES_MIN,
            MAX_RESPONSE_BYTES_MAX,
        )

        if status is PinStatus.VERIFIED:
            if version is None or sha is None or reason is not None:
                raise ConfigInvalid("field.status:verified_shape")
        else:
            if version is not None or sha is not None or reason is None:
                raise ConfigInvalid("field.status:unverified_shape")

        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "cli_version", version)
        object.__setattr__(self, "cli_sha256", sha)
        object.__setattr__(self, "cli_source", source)
        object.__setattr__(self, "model_allowlist", models)
        object.__setattr__(self, "allowed_origins", origins)
        object.__setattr__(self, "connect_timeout_s", connect_timeout)
        object.__setattr__(self, "max_total_s", max_total)
        object.__setattr__(self, "max_request_bytes", max_request)
        object.__setattr__(self, "max_response_bytes", max_response)

    @property
    def is_verified(self) -> bool:
        return self.status is PinStatus.VERIFIED

    @property
    def primary_origin(self) -> str:
        """First allowlisted origin; requests only ever target an allowlisted one."""

        return self.allowed_origins[0]

    def require_verified(self) -> None:
        """Raise :class:`LiveExecutionBlocked` unless the pin is verified."""

        if self.status is not PinStatus.VERIFIED:
            raise LiveExecutionBlocked("pin.status:UNVERIFIED")

    def require_model(self, model: object) -> str:
        """Raise :class:`ModelNotAllowed` unless ``model`` is allowlisted."""

        if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
            raise ModelNotAllowed("model.shape")
        if model not in self.model_allowlist:
            raise ModelNotAllowed("model.not_allowlisted")
        return model

    @classmethod
    def from_mapping(
        cls, data: Mapping[str, object] | Iterable[tuple[str, object]]
    ) -> ProviderPin:
        """Build a pin from a mapping or an iterable of ``(key, value)`` pairs.

        Accepting pairs allows callers that decode JSON themselves to retain
        duplicate-key detection (a plain mapping cannot represent duplicates).
        """

        if isinstance(data, Mapping):
            items: list[tuple[str, object]] = list(data.items())
        else:
            if isinstance(data, (str, bytes, bytearray)):
                raise ConfigInvalid("mapping.type")
            try:
                raw_items = list(data)
            except TypeError:
                raise ConfigInvalid("mapping.type") from None
            items = []
            for item in raw_items:
                if not isinstance(item, (tuple, list)) or len(item) != 2:
                    raise ConfigInvalid("mapping.entry")
                items.append((item[0], item[1]))  # type: ignore[arg-type]

        seen: set[str] = set()
        values: dict[str, object] = {}
        for key, value in items:
            if not isinstance(key, str):
                raise ConfigInvalid("mapping.key_type")
            if key in seen:
                raise ConfigInvalid("mapping.duplicate_key")
            seen.add(key)
            if key not in _PIN_KEYS:
                raise ConfigInvalid("mapping.unknown_key")
            values[key] = value
        if seen != _PIN_KEYS:
            raise ConfigInvalid("mapping.missing_key")
        return cls(**values)  # type: ignore[arg-type]

    def to_mapping(self) -> dict[str, object]:
        """Return a JSON-safe mapping (used by audit/evidence, never by requests)."""

        return {
            "status": self.status.value,
            "reason": self.reason,
            "cli_version": self.cli_version,
            "cli_sha256": self.cli_sha256,
            "cli_source": self.cli_source,
            "model_allowlist": list(self.model_allowlist),
            "allowed_origins": list(self.allowed_origins),
            "connect_timeout_s": self.connect_timeout_s,
            "max_total_s": self.max_total_s,
            "max_request_bytes": self.max_request_bytes,
            "max_response_bytes": self.max_response_bytes,
        }


def parse_pin_json(payload: str | bytes | bytearray) -> ProviderPin:
    """Strictly decode and validate a pin from JSON text or bytes."""

    try:
        data = strict_load_object(payload, max_bytes=MAX_PIN_BYTES)
    except JsonRejected as exc:
        raise ConfigInvalid(f"pin.{exc.detail}") from None
    return ProviderPin.from_mapping(data)


def load_pin(path: str | pathlib.Path) -> ProviderPin:
    """Strictly read and validate a pin file.

    The file is opened read-only, at most :data:`MAX_PIN_BYTES` (+1 to detect
    oversize) are read, and any I/O error is surfaced as ``CONFIG_INVALID``
    without echoing the path or file content.
    """

    try:
        file_path = pathlib.Path(path)
    except TypeError:
        raise ConfigInvalid("pin.path_type") from None
    try:
        with file_path.open("rb") as handle:
            raw = handle.read(MAX_PIN_BYTES + 1)
    except OSError:
        raise ConfigInvalid("pin.io_error") from None
    if len(raw) > MAX_PIN_BYTES:
        raise ConfigInvalid("pin.json.too_large")
    try:
        data = strict_load_object(raw, max_bytes=MAX_PIN_BYTES)
    except JsonRejected as exc:
        raise ConfigInvalid(f"pin.{exc.detail}") from None
    return ProviderPin.from_mapping(data)


def default_pin_path() -> pathlib.Path:
    """Location of the packaged pin record shipped with this adapter."""

    return pathlib.Path(__file__).with_name("PIN.json")


def load_default_pin() -> ProviderPin:
    """Load the packaged pin record (currently ``UNVERIFIED``)."""

    return load_pin(default_pin_path())


__all__ = [
    "CONNECT_TIMEOUT_MIN_S",
    "CONNECT_TIMEOUT_MAX_S",
    "MAX_TOTAL_MIN_S",
    "MAX_TOTAL_MAX_S",
    "MAX_REQUEST_BYTES_MIN",
    "MAX_REQUEST_BYTES_MAX",
    "MAX_RESPONSE_BYTES_MIN",
    "MAX_RESPONSE_BYTES_MAX",
    "MAX_MODELS",
    "MAX_ORIGINS",
    "PinStatus",
    "ProviderPin",
    "parse_pin_json",
    "load_pin",
    "default_pin_path",
    "load_default_pin",
]
