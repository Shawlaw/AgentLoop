"""Shared limits for HTTP header validation."""

from typing import Final

MAX_HEADER_NAME_CHARS: Final = 128
MAX_HEADER_VALUE_CHARS: Final = 4096
MAX_RESPONSE_HEADERS: Final = 64
