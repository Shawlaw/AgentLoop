"""Model provider adapters.

A01 owns :mod:`agent_loop.providers.opencode_go`, the OpenCode Go headless
adapter kernel (mock-first; live execution blocked on an ``UNVERIFIED`` pin).
Later nodes may add sibling provider packages here; each adapter must keep the
same discipline: injected transport, verified pin before egress, strict
parsing of untrusted responses, control-plane projection of outbound task
data and no credentials in the adapter process.

The public surface is exactly ``opencode_go.__all__``; this module re-exports
it so callers can depend on either ``agent_loop.providers`` or the provider
subpackage.
"""

from __future__ import annotations

from . import opencode_go as _opencode_go
from .opencode_go import *  # noqa: F401,F403 - public surface defined by __all__

__all__ = list(_opencode_go.__all__)
