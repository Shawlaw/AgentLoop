"""Stable provider sessions and canonical request headers.

Threat boundary
---------------
A session id is the only correlation handle the provider sees.  It is
generated locally (never derived from repository data, prompts or the
capability token) and must match ``^[A-Za-z0-9_-]{16,128}$`` so it cannot
carry separators, quotes or control characters into HTTP headers or logs.

``build_headers`` is the single place request headers are created.  Callers
may contribute extra headers, but any attempt to set the reserved session
header, credentials (``authorization``/``cookie``), ``content-length``,
``host`` or transport-control headers is rejected with
``HEADER_FORBIDDEN`` rather than silently stripped - a silent strip would
hide a caller bug that might be a probe.  No API key is ever accepted here.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Protocol

from ._headers import MAX_HEADER_NAME_CHARS
from .contract import is_credential_field
from .errors import ConfigInvalid, HeaderForbidden

SESSION_HEADER: Final = "x-opencode-session"
SESSION_ID_MIN_CHARS: Final = 16
SESSION_ID_MAX_CHARS: Final = 128
MAX_USER_AGENT_CHARS: Final = 256
MAX_EXTRA_HEADER_CHARS: Final = 1024
MAX_EXTRA_HEADERS: Final = 16

DEFAULT_USER_AGENT: Final = "agent-loop-provider/0.1 (+mock-unverified)"

_SESSION_ID_RE: Final = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_HEADER_NAME_RE: Final = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")

#: Headers the adapter owns or that must never appear on an egress request.
RESERVED_HEADERS: Final = frozenset(
    {
        SESSION_HEADER,
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "content-type",
        "content-length",
        "host",
        "connection",
        "transfer-encoding",
        "upgrade",
        "expect",
        "user-agent",
    }
)


def _is_printable(text: str) -> bool:
    """True only for printable ASCII (HTTP header values are ASCII/obs-text)."""

    for char in text:
        if not 0x20 <= ord(char) <= 0x7E:
            return False
    return True


@dataclass(frozen=True, slots=True)
class SessionId:
    """A validated provider session identifier."""

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or not _SESSION_ID_RE.fullmatch(self.value):
            raise ConfigInvalid("session.invalid_format")

    @classmethod
    def coerce(cls, value: SessionId | str) -> SessionId:
        """Return ``value`` as a :class:`SessionId`, validating plain strings."""

        if isinstance(value, SessionId):
            return value
        if isinstance(value, str):
            return cls(value)
        raise ConfigInvalid("session.type")

    def __str__(self) -> str:
        return self.value


class SessionFactory(Protocol):
    """Callable producing a fresh :class:`SessionId` per provider run."""

    def __call__(self) -> SessionId: ...


class _RandomSessionFactory:
    def __call__(self) -> SessionId:
        candidate = secrets.token_urlsafe(32)
        if not _SESSION_ID_RE.fullmatch(candidate):
            raise ConfigInvalid("session.generation")
        return SessionId(candidate)


def default_session_factory() -> SessionFactory:
    """Return the default factory backed by :func:`secrets.token_urlsafe`."""

    return _RandomSessionFactory()


def _require_header_value(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigInvalid(f"header.{name}:type")
    if not 1 <= len(value) <= MAX_EXTRA_HEADER_CHARS:
        raise ConfigInvalid(f"header.{name}:length")
    if not _is_printable(value):
        raise ConfigInvalid(f"header.{name}:charset")
    return value


def build_headers(
    session: SessionId | str,
    user_agent: str = DEFAULT_USER_AGENT,
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build the canonical request header mapping.

    ``session`` is validated, ``user_agent`` must be a short printable string,
    and ``extra_headers`` may only add non-reserved, non-sensitive headers.
    The returned mapping is a fresh dict owned by the caller.
    """

    session_id = SessionId.coerce(session)

    if not isinstance(user_agent, str):
        raise ConfigInvalid("user_agent:type")
    if not 1 <= len(user_agent) <= MAX_USER_AGENT_CHARS:
        raise ConfigInvalid("user_agent:length")
    if not _is_printable(user_agent):
        raise ConfigInvalid("user_agent:charset")

    headers: dict[str, str] = {
        "content-type": "application/json",
        SESSION_HEADER: session_id.value,
        "user-agent": user_agent,
    }

    if extra_headers is None:
        return headers
    if not isinstance(extra_headers, Mapping):
        raise ConfigInvalid("headers:type")
    if len(extra_headers) > MAX_EXTRA_HEADERS:
        raise ConfigInvalid("headers:length")
    for index, (raw_name, raw_value) in enumerate(extra_headers.items()):
        if index >= MAX_EXTRA_HEADERS:
            raise ConfigInvalid("headers:length")
        if not isinstance(raw_name, str) or not raw_name:
            raise ConfigInvalid("header:name_type")
        if len(raw_name) > MAX_HEADER_NAME_CHARS:
            raise ConfigInvalid("header:name_length")
        name = raw_name.lower()
        if not _HEADER_NAME_RE.fullmatch(name):
            raise ConfigInvalid("header:name_shape")
        if name in RESERVED_HEADERS:
            if name == SESSION_HEADER:
                raise HeaderForbidden("header.session")
            raise HeaderForbidden("header.reserved")
        if name in headers:
            raise ConfigInvalid("headers:duplicate")
        if is_credential_field(raw_name):
            raise HeaderForbidden("header.credential")
        headers[name] = _require_header_value(raw_value, "value")
    return headers


__all__ = [
    "SESSION_HEADER",
    "SESSION_ID_MIN_CHARS",
    "SESSION_ID_MAX_CHARS",
    "DEFAULT_USER_AGENT",
    "RESERVED_HEADERS",
    "SessionId",
    "SessionFactory",
    "default_session_factory",
    "build_headers",
]
