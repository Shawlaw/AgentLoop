"""Deterministic synthetic fixtures for the A01 test suite.

Everything here is synthetic.  The SHA-256 used by the fake "verified" pin is
computed from a local canary string; it is *not* the OpenCode CLI digest and
must never be copied into ``PIN.json``.  The ``CANARY_*`` values are
placeholder secrets used only to prove that the adapter rejects or filters
credential material; they are never real credentials.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any

from agent_loop.providers.opencode_go import (
    BrokerRequest,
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
CANARY_API_KEY = "synthetic-canary-api-material-a01-0001"
CANARY_CAPABILITY_TOKEN = "synthetic-canary-capability-a01-0001"
#: Alphanumeric token that also passes the field-name filter and the session-id
#: grammar, used to exercise token-as-key / token-as-session boundaries.
#: Built by concatenation so no secret-looking literal appears in the tree.
ALNUM_CAPABILITY_TOKEN = "canarytoken" + "000000000001"
#: Decimal-only token used to exercise numeric serialization/reflection paths.
NUMERIC_CAPABILITY_TOKEN = "1234567890" + "123456"

MODEL = "opencode-go/mock-model"
OTHER_MODEL = "opencode-go/other-model"
ORIGIN = "https://broker.test.invalid"
OTHER_ORIGIN = "https://other.test.invalid"
SESSION_VALUE = "deterministic-session-0001"
USER_AGENT = "agent-loop-test/1"


class OutOfRangeTimezone(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta:
        return timedelta(hours=24)


class FixedClock:
    """Callable clock returning a fixed aware timestamp."""

    def __init__(self, moment: datetime = FIXED_NOW) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


class ManualClock:
    """Callable clock whose time the test advances explicitly."""

    def __init__(self, moment: datetime = FIXED_NOW) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment

    def advance(self, **kwargs: float) -> None:
        self.moment = self.moment + timedelta(**kwargs)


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


def missing_usage_result_object(**overrides: object) -> dict[str, object]:
    """A result-shaped object with the ``usage`` field omitted."""

    result = result_object(**overrides)
    del result["usage"]
    return result


def small_result_object(**overrides: object) -> dict[str, object]:
    """Compact but valid result (short summary, no files, one usage window)."""

    values: dict[str, object] = {
        "summary": "",
        "files_changed": [],
        "usage": usage_object([window("five_hour", 10, 100, "2026-12-07T13:00:00Z")]),
    }
    values.update(overrides)
    return result_object(**values)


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


def response(
    status: int,
    *,
    body: bytes | str = b"",
    headers: dict[str, str] | None = None,
) -> BrokerResponse:
    if isinstance(body, str):
        body = body.encode("utf-8")
    return BrokerResponse(status=status, headers=headers or {}, body=body)


def valid_payload(**task_overrides: object) -> dict[str, object]:
    task: dict[str, object] = {"prompt": "do work", "task_id": "task-1"}
    task.update(task_overrides)
    return {"model": MODEL, "task": task}


def request_headers(**overrides: str) -> dict[str, str]:
    headers = {"content-type": "application/json", "user-agent": USER_AGENT}
    headers.update(overrides)
    return headers


def broker_request(
    *,
    session: SessionId | None = None,
    headers: dict[str, str] | None = None,
    body: bytes = b"{}",
    **overrides: object,
) -> BrokerRequest:
    values: dict[str, object] = {
        "origin": ORIGIN,
        "method": "POST",
        "path": "/inference",
        "headers": request_headers() if headers is None else headers,
        "body": body,
        "session": session_id() if session is None else session,
    }
    values.update(overrides)
    return BrokerRequest(**values)  # type: ignore[arg-type]


class RecordingEgress:
    """Synthetic broker adapter recording the exact forwarded arguments.

    ``on_send`` may mutate the injected clock (to simulate a slow egress) and
    its return value is delivered as the egress result.
    """

    def __init__(self, result: object = (200, {}, b""), on_send: Any = None) -> None:
        self.result = result
        self.on_send = on_send
        self.calls: list[dict[str, object]] = []

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        *,
        connect_timeout_s: float,
        deadline: datetime,
    ) -> object:
        self.calls.append(
            {
                "origin": origin,
                "method": method,
                "path": path,
                "headers": dict(headers),
                "body": body,
                "connect_timeout_s": connect_timeout_s,
                "deadline": deadline,
            }
        )
        if self.on_send is not None:
            self.on_send()
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result
