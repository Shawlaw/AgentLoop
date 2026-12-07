"""Packaged PIN status and blocked live-execution tests (test_pin_status.py, R2).

The real ``opencode run`` smoke test is BLOCKED by missing real-environment
facts (CLI absent, no owner key, unverified Go terms/usage).  It is recorded
as a skipped test with the exact reason and is *not* evidence of a passing
live check.
"""

from __future__ import annotations

import unittest

from agent_loop.providers.opencode_go import (
    INFERENCE_PATH,
    BrokerRequest,
    BrokerTransport,
    LiveExecutionBlocked,
    MockTransport,
    OpenCodeGoClient,
    PinStatus,
    ReasonCode,
    SessionId,
    load_default_pin,
)

from . import support


class PackagedPinBlockedTests(unittest.TestCase):
    def test_packaged_pin_is_unverified(self) -> None:
        pin = load_default_pin()
        self.assertIs(pin.status, PinStatus.UNVERIFIED)
        self.assertIsNone(pin.cli_version)
        self.assertIsNone(pin.cli_sha256)
        self.assertIsNotNone(pin.reason)

    def test_live_client_is_blocked_by_packaged_pin(self) -> None:
        pin = load_default_pin()
        transport = MockTransport([support.success_response()])
        client = OpenCodeGoClient(
            pin,
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        with self.assertRaises(LiveExecutionBlocked) as caught:
            client.run_task(
                {"model": pin.model_allowlist[0], "task": {"prompt": "x"}},
                SessionId(support.SESSION_VALUE),
                support.capability(),
            )
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)
        self.assertEqual(transport.requests, [])

    def test_broker_transport_is_blocked_by_packaged_pin(self) -> None:
        pin = load_default_pin()

        class Egress:
            def __init__(self) -> None:
                self.calls = 0

            def send(self, origin, method, path, headers, body, *, connect_timeout_s, deadline):  # type: ignore[no-untyped-def]
                self.calls += 1
                return (200, {}, b"")

        egress = Egress()
        transport = BrokerTransport(pin, egress, clock=support.FixedClock())
        request = BrokerRequest(
            origin=pin.allowed_origins[0],
            method="POST",
            path=INFERENCE_PATH,
            headers={"content-type": "application/json"},
            body=b"{}",
            session=SessionId(support.SESSION_VALUE),
        )
        with self.assertRaises(LiveExecutionBlocked) as caught:
            transport.send(request, deadline=support.FIXED_NOW)
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)
        self.assertEqual(egress.calls, 0)

    @unittest.skip(
        "BLOCKED: real `opencode run` headless smoke requires an installed and "
        "pinned OpenCode CLI (version + SHA-256), an owner-authorized Go key, "
        "and confirmed Go terms / Extra Usage; none are available offline."
    )
    def test_real_opencode_run_smoke(self) -> None:  # pragma: no cover - never runs
        self.fail("real OpenCode CLI smoke is BLOCKED and must stay skipped")


if __name__ == "__main__":
    unittest.main()
