"""Deterministic synthetic fixtures for the A01 test suite.

Everything here is synthetic.  The SHA-256 used by the fake "verified" pin is
computed from a local canary string; it is *not* the OpenCode CLI digest and
must never be copied into ``PIN.json``.  The strings named ``CANARY_*`` are
placeholder secrets used only to prove that the adapter never forwards or
prints them.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from agent_loop.providers.opencode_go import (
    BrokerResponse,
    Capability,
    ProviderPin,
    SessionId,
    UsageSnapshot,
)

FIXED_NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)

#: Synthetic digest of a local canary - never a real CLI checksum.
SYNTHETIC_SHA256 = hashlib.sha256(b"a01-synthetic-cli-canary").hexdigest()
SYNTHETIC_CLI_VERSION = "0.0.0-a01-synthetic"
CANARY_API_KEY = "canary-api-key-not-a-real-credential-0001"
CANARY_CAPABILITY_TOKEN = "canary-capability-token-0001"

MODEL = "opencode-go/mock-model"
OTHER_MODEL = "opencode-go/other-model"
ORIGIN = "https://broker.test.invalid"
OTHER_ORIGIN = "https://other.test.invalid"
SESSION_VALUE = "deterministic-session-0001"


class FixedClock:
    """Callable clock returning a fixed aware timestamp."""

    def __init__(self, moment: datetime = FIXED_NOW) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


def pin_mapping(**overrides: object) -> dict[str, object]:
    """Return a complete, synthetic VERIFIED pin mapping."""

    mapping: dict[str, object] = {
        "status": "VERIFIED",
        "reason": None,
        "cli_version": SYNTHETIC_CLI_VERSION,
        "cli_sha256": SYNTHETIC_SHA256,
        "cli_source": "https://example.invalid/opencode/releases",
        "model_allowlist": [MODEL],
        "allowed_origins": [ORIGIN],
        "connect_timeout_s": 5.0,
        "max_total_s": 30.0,
        "max_request_bytes": 65536,
        "max_response_bytes": 65536,
    }
    mapping.update(overrides)
    return mapping


def verified_pin(**overrides: object) -> ProviderPin:
    return ProviderPin.from_mapping(pin_mapping(**overrides))


def unverified_pin(**overrides: object) -> ProviderPin:
    mapping = pin_mapping(
        status="UNVERIFIED",
        reason="synthetic blocked pin",
        cli_version=None,
        cli_sha256=None,
    )
    mapping.update(overrides)
    return ProviderPin.from_mapping(mapping)


def session_id(value: str = SESSION_VALUE) -> SessionId:
    return SessionId(value)


def deterministic_session_factory(value: str = SESSION_VALUE) -> Any:
    def factory() -> SessionId:
        return SessionId(value)

    return factory


def capability(
    *,
    expires_at: datetime | None = None,
    task_id: str = "task-canary-12345678",
    role: str = "worker",
    token: str = CANARY_CAPABILITY_TOKEN,
) -> Capability:
    return Capability(
        task_id=task_id,
        role=role,
        expires_at=FIXED_NOW + timedelta(hours=1) if expires_at is None else expires_at,
        token=token,
    )


def window(
    kind: str = "five_hour",
    remaining: int = 10,
    limit: int = 100,
    reset_at: str = "2026-12-07T13:00:00Z",
) -> dict[str, object]:
    return {"kind": kind, "remaining": remaining, "limit": limit, "reset_at": reset_at}


def usage_object(windows: list[dict[str, object]] | None = None) -> dict[str, object]:
    if windows is None:
        windows = [
            window("five_hour", 10, 100, "2026-12-07T13:00:00Z"),
            window("weekly", 500, 2000, "2026-12-10T00:00:00Z"),
            window("monthly", 9000, 10000, "2027-01-01T00:00:00Z"),
        ]
    return {"windows": windows}


def usage_snapshot(windows: list[dict[str, object]] | None = None) -> UsageSnapshot:
    return UsageSnapshot.from_object(usage_object(windows))


def result_object(**overrides: object) -> dict[str, object]:
    result: dict[str, object] = {
        "status": "completed",
        "summary": "did the canary work",
        "files_changed": ["src/agent_loop/providers/opencode_go/errors.py"],
        "usage": usage_object(),
        "model": MODEL,
        "session_id": SESSION_VALUE,
    }
    result.update(overrides)
    return result


def json_text(value: object) -> str:
    return json.dumps(value)


def json_bytes(value: object) -> bytes:
    return json_text(value).encode("utf-8")


def success_response(
    body: bytes | str | None = None,
    *,
    session: str = SESSION_VALUE,
    content_type: str = "application/json",
) -> BrokerResponse:
    if body is None:
        body = json_bytes(result_object(session_id=session))
    if isinstance(body, str):
        body = body.encode("utf-8")
    return BrokerResponse(status=200, headers={"content-type": content_type}, body=body)


def response(status: int, *, body: bytes | str = b"", headers: dict[str, str] | None = None) -> BrokerResponse:
    if isinstance(body, str):
        body = body.encode("utf-8")
    return BrokerResponse(status=status, headers=headers or {}, body=body)


def valid_payload(**task_overrides: object) -> dict[str, object]:
    task: dict[str, object] = {"prompt": "do work", "task_id": "task-1"}
    task.update(task_overrides)
    return {"model": MODEL, "task": task}
