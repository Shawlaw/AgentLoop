"""Client orchestration tests: mock end-to-end, classification, retries, secrets."""

from __future__ import annotations

import json
import unittest
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta

from agent_loop.providers.opencode_go import (
    DEFAULT_USER_AGENT,
    INFERENCE_PATH,
    AuthBlocked,
    BrokerResponse,
    BrokerTransport,
    Capability,
    ConfigInvalid,
    LiveExecutionBlocked,
    MockTransport,
    ModelNotAllowed,
    OpenCodeGoClient,
    PossiblyBilledTimeout,
    ProtocolViolation,
    QuotaExhausted,
    RateLimited,
    ReasonCode,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    SessionId,
    TransientUpstream,
    TransportTimeout,
    mask_capability,
)

from . import support

PAYLOAD = support.valid_payload()
GOLDEN_BODY = (
    b'{"model":"opencode-go/mock-model",'
    b'"task":{"prompt":"do work","task_id":"task-1"}}'
)


def make_client(
    outcomes: Iterable[BrokerResponse | BaseException] | None = None,
    *,
    pin: object | None = None,
    clock: object | None = None,
    session_factory: object | None = None,
    transport: object | None = None,
    **kwargs: object,
) -> tuple[OpenCodeGoClient, MockTransport]:
    mock = MockTransport([support.success_response()] if outcomes is None else list(outcomes))
    client = OpenCodeGoClient(
        support.verified_pin() if pin is None else pin,  # type: ignore[arg-type]
        mock if transport is None else transport,  # type: ignore[arg-type]
        support.deterministic_session_factory() if session_factory is None else session_factory,  # type: ignore[arg-type]
        support.FixedClock() if clock is None else clock,  # type: ignore[arg-type]
        **kwargs,  # type: ignore[arg-type]
    )
    return client, mock


class ClientSuccessTests(unittest.TestCase):
    def test_mock_round_trip_and_golden_request(self) -> None:
        client, transport = make_client()
        capability = support.capability()
        result = client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)

        self.assertEqual(result.status.value, "completed")
        self.assertEqual(result.model, support.MODEL)
        self.assertEqual(result.session_id, support.SESSION_VALUE)
        self.assertEqual(len(transport.requests), 1)
        request = transport.requests[0]
        self.assertEqual(request.origin, support.ORIGIN)
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.path, INFERENCE_PATH)
        self.assertEqual(
            request.headers,
            {
                "content-type": "application/json",
                "x-opencode-session": support.SESSION_VALUE,
                "user-agent": DEFAULT_USER_AGENT,
            },
        )
        self.assertEqual(request.body, GOLDEN_BODY)

    def test_request_contains_no_credential_material(self) -> None:
        client, transport = make_client()
        client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        request = transport.requests[0]
        haystack = json.dumps(dict(request.headers)) + request.body.decode("ascii")
        self.assertNotIn(support.CANARY_API_KEY, haystack)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, haystack)
        self.assertNotIn("authorization", request.headers)
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("cookie", request.headers)

    def test_session_is_minted_when_omitted(self) -> None:
        client, transport = make_client()
        client.run_task(PAYLOAD, None, support.capability())
        self.assertEqual(
            transport.requests[0].headers["x-opencode-session"], support.SESSION_VALUE
        )

    def test_session_can_be_a_plain_string(self) -> None:
        client, _ = make_client()
        result = client.run_task(PAYLOAD, support.SESSION_VALUE, support.capability())
        self.assertEqual(result.session_id, support.SESSION_VALUE)

    def test_golden_body_serialization(self) -> None:
        client, transport = make_client()
        payload = {"model": support.MODEL, "task": {"prompt": "do work", "task_id": "task-1"}}
        client.run_task(payload, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(transport.requests[0].body, GOLDEN_BODY)

    def test_repr_is_sanitized(self) -> None:
        client, _ = make_client()
        rendered = repr(client)
        self.assertIn("pin=VERIFIED", rendered)
        self.assertNotIn(support.SESSION_VALUE, rendered)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, rendered)
        self.assertNotIn(support.SYNTHETIC_SHA256, rendered)


class ClientBlockingTests(unittest.TestCase):
    def test_unverified_pin_blocks_everything(self) -> None:
        client, transport = make_client(pin=support.unverified_pin())
        with self.assertRaises(LiveExecutionBlocked) as caught:
            client.run_task({}, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)
        self.assertEqual(transport.requests, [])

    def test_model_must_be_allowlisted(self) -> None:
        client, transport = make_client()
        payload = {"model": support.OTHER_MODEL, "task": {"prompt": "x"}}
        with self.assertRaises(ModelNotAllowed) as caught:
            client.run_task(payload, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.MODEL_NOT_ALLOWED)
        self.assertEqual(transport.requests, [])

    def test_payload_shape_is_strict(self) -> None:
        client, transport = make_client()
        bad_payloads: list[object] = [
            [],
            "payload",
            {},
            {"model": support.MODEL},
            {"task": {}},
            {"model": support.MODEL, "task": {}, "extra": 1},
            {"model": 42, "task": {}},
            {"model": support.MODEL, "task": {"bad": float("nan")}},
            {"model": support.MODEL, "task": {"bad": {1, 2}}},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=repr(payload)):
                with self.assertRaises(ProtocolViolation):
                    client.run_task(payload, SessionId(support.SESSION_VALUE), support.capability())  # type: ignore[arg-type]
        self.assertEqual(transport.requests, [])

    def test_expired_capability_is_auth_blocked(self) -> None:
        client, transport = make_client()
        expired = support.capability(expires_at=support.FIXED_NOW)
        with self.assertRaises(AuthBlocked) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), expired)
        self.assertIs(caught.exception.reason, ReasonCode.AUTH_BLOCKED)
        self.assertIn("capability.expired", caught.exception.detail)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, str(caught.exception))
        self.assertEqual(transport.requests, [])

    def test_naive_clock_is_rejected(self) -> None:
        client, transport = make_client(clock=lambda: datetime(2026, 1, 1, 0, 0, 0))
        with self.assertRaises(ConfigInvalid):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(transport.requests, [])

    def test_request_over_limit_blocks_before_transport(self) -> None:
        client, transport = make_client(pin=support.verified_pin(max_request_bytes=16))
        with self.assertRaises(RequestTooLarge) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertEqual(transport.requests, [])


class ClientClassificationTests(unittest.TestCase):
    def test_401_and_403_are_auth_blocked(self) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                client, transport = make_client([support.response(status)])
                with self.assertRaises(AuthBlocked) as caught:
                    client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
                self.assertIs(caught.exception.reason, ReasonCode.AUTH_BLOCKED)
                self.assertEqual(len(transport.requests), 1)

    def test_429_with_retry_after_is_rate_limited_without_retry(self) -> None:
        client, transport = make_client(
            [support.response(429, headers={"retry-after": "120"})]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.RATE_LIMITED)
        self.assertIn("retry_at:2026-12-07T12:02:00+00:00", caught.exception.detail)
        self.assertIn("manual:0", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_429_without_retry_after_requires_manual_check(self) -> None:
        client, transport = make_client([support.response(429)])
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("manual:1", caught.exception.detail)
        self.assertIn("retry_at:2026-12-07T12:01:00+00:00", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_429_with_unparseable_usage_still_fails_closed(self) -> None:
        client, _ = make_client(
            [
                support.response(
                    429,
                    body=json.dumps({"bogus": True}),
                    headers={"content-type": "application/json"},
                )
            ]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("manual:1", caught.exception.detail)

    def test_429_usage_reset_is_used(self) -> None:
        body = json.dumps(support.usage_object())
        client, _ = make_client(
            [support.response(429, body=body, headers={"content-type": "application/json"})]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("retry_at:2027-01-01T00:00:00+00:00", caught.exception.detail)
        self.assertIn("manual:0", caught.exception.detail)

    def test_429_exhausted_usage_is_quota_exhausted(self) -> None:
        windows = [
            support.window("five_hour", 0, 100, "2026-12-07T13:00:00Z"),
            support.window("weekly", 500, 2000, "2026-12-10T00:00:00Z"),
            support.window("monthly", 9000, 10000, "2027-01-01T00:00:00Z"),
        ]
        body = json.dumps(support.usage_object(windows))
        client, transport = make_client(
            [support.response(429, body=body, headers={"content-type": "application/json"})]
        )
        with self.assertRaises(QuotaExhausted) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.QUOTA_EXHAUSTED)
        self.assertEqual(len(transport.requests), 1)

    def test_unknown_status_is_protocol_violation_without_retry(self) -> None:
        client, transport = make_client([support.response(418)])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)
        self.assertIn("status:418", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_response_over_limit_is_rejected_before_parse(self) -> None:
        client, _ = make_client(
            [support.success_response()],
            pin=support.verified_pin(max_response_bytes=16),
        )
        with self.assertRaises(ResponseTooLarge) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)

    def test_missing_or_wrong_content_type_is_rejected(self) -> None:
        for headers in ({}, {"content-type": "text/html"}):
            with self.subTest(headers=headers):
                client, _ = make_client(
                    [
                        BrokerResponse(
                            status=200,
                            headers=headers,
                            body=support.json_bytes(support.result_object()),
                        )
                    ]
                )
                with self.assertRaises(ProtocolViolation) as caught:
                    client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
                self.assertIn("content_type", caught.exception.detail)

    def test_session_mismatch_is_rejected(self) -> None:
        client, _ = make_client([support.success_response(session="different-session-0001")])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("session.mismatch", caught.exception.detail)

    def test_result_model_must_be_allowlisted(self) -> None:
        client, _ = make_client(
            [support.success_response(body=support.json_bytes(support.result_object(model=support.OTHER_MODEL)))]
        )
        with self.assertRaises(ModelNotAllowed):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())


class ClientRetryTests(unittest.TestCase):
    def test_transient_is_retried_then_succeeds(self) -> None:
        client, transport = make_client([support.response(500), support.success_response()])
        result = client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(result.status.value, "completed")
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(transport.requests[0], transport.requests[1])

    def test_transient_budget_exhaustion(self) -> None:
        client, transport = make_client(
            [support.response(500), support.response(503), support.success_response()],
            max_transient_attempts=2,
        )
        with self.assertRaises(TransientUpstream) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.TRANSIENT_UPSTREAM)
        self.assertIn("attempts:2", caught.exception.detail)
        self.assertEqual(len(transport.requests), 2)

    def test_retry_budget_is_bounded(self) -> None:
        with self.assertRaises(ConfigInvalid):
            make_client(max_transient_attempts=4)
        with self.assertRaises(ConfigInvalid):
            make_client(max_transient_attempts=0)

    def test_timeout_is_not_retried(self) -> None:
        client, transport = make_client([TransportTimeout()])
        with self.assertRaises(PossiblyBilledTimeout) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.POSSIBLY_BILLED_TIMEOUT)
        self.assertEqual(len(transport.requests), 1)

    def test_builtin_timeout_is_not_retried(self) -> None:
        client, transport = make_client([TimeoutError("slow")])
        with self.assertRaises(PossiblyBilledTimeout):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(len(transport.requests), 1)

    def test_unknown_transport_error_is_not_retried(self) -> None:
        client, transport = make_client([RuntimeError("boom")])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("transport.error", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_non_broker_response_type_is_rejected(self) -> None:
        client, _ = make_client(["not-a-response"])  # type: ignore[list-item]
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("transport.response_type", caught.exception.detail)


class ClientDependencyTests(unittest.TestCase):
    def test_constructor_validates_dependencies(self) -> None:
        cases = [
            {"pin": "pin"},
            {"transport": object()},
            {"session_factory": "factory"},
            {"clock": "clock"},
            {"policy": "policy"},
            {"max_transient_attempts": True},
            {"user_agent": 42},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                kwargs: dict[str, object] = {
                    "pin": support.verified_pin(),
                    "transport": MockTransport([]),
                    "session_factory": support.deterministic_session_factory(),
                    "clock": support.FixedClock(),
                }
                kwargs.update(overrides)
                with self.assertRaises(ConfigInvalid):
                    OpenCodeGoClient(**kwargs)  # type: ignore[arg-type]

    def test_factory_errors_fail_closed(self) -> None:
        client, transport = make_client(session_factory=lambda: "short")
        with self.assertRaises(ConfigInvalid):
            client.run_task(PAYLOAD, None, support.capability())
        self.assertEqual(transport.requests, [])

        def broken_factory() -> SessionId:
            raise RuntimeError("factory blew up")

        client, transport = make_client(session_factory=broken_factory)
        with self.assertRaises(ConfigInvalid) as caught:
            client.run_task(PAYLOAD, None, support.capability())
        self.assertIn("session.factory_error", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_capability_shape_is_validated(self) -> None:
        bad = [
            {"task_id": "", "role": "worker", "expires_at": support.FIXED_NOW, "token": support.CANARY_CAPABILITY_TOKEN},
            {"task_id": "task-1", "role": "Worker!", "expires_at": support.FIXED_NOW, "token": support.CANARY_CAPABILITY_TOKEN},
            {"task_id": "task-1", "role": "worker", "expires_at": support.FIXED_NOW, "token": "short"},
            {"task_id": "task-1", "role": "worker", "expires_at": support.FIXED_NOW, "token": support.CANARY_CAPABILITY_TOKEN + " with space"},
            {"task_id": "task-1", "role": "worker", "expires_at": support.FIXED_NOW, "token": "a" * 15 + "\x00"},
        ]
        for kwargs in bad:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ConfigInvalid):
                    Capability(**kwargs)  # type: ignore[arg-type]
        with self.assertRaises(ConfigInvalid):
            Capability(
                task_id="task-1",
                role="worker",
                expires_at=datetime(2026, 1, 1),
                token=support.CANARY_CAPABILITY_TOKEN,
            )

    def test_capability_token_never_appears_in_repr(self) -> None:
        capability = support.capability()
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, repr(capability))
        self.assertIn("task-canary-12345678", repr(capability))
        masked = mask_capability(capability)
        self.assertEqual(masked, "role=worker task=task-can")
        self.assertNotIn("task-canary-12345678", masked)
        with self.assertRaises(ConfigInvalid):
            mask_capability("capability")  # type: ignore[arg-type]


class ClientBrokerTransportIntegrationTests(unittest.TestCase):
    class RecordingEgress:
        def __init__(self, result: object) -> None:
            self.result = result
            self.calls: list[dict[str, object]] = []

        def send(
            self,
            origin: str,
            method: str,
            path: str,
            headers: Mapping[str, str],
            body: bytes,
        ) -> object:
            self.calls.append({"origin": origin, "body": body})
            if isinstance(self.result, BaseException):
                raise self.result
            return self.result

    def test_client_over_broker_transport(self) -> None:
        body = support.json_bytes(support.result_object())
        egress = self.RecordingEgress((200, {"Content-Type": "application/json"}, body))
        transport = BrokerTransport(support.verified_pin(), egress)
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        result = client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(result.status.value, "completed")
        self.assertEqual(len(egress.calls), 1)
        self.assertEqual(egress.calls[0]["origin"], support.ORIGIN)
        self.assertEqual(egress.calls[0]["body"], GOLDEN_BODY)

    def test_client_surfaces_broker_redirect_refusal(self) -> None:
        egress = self.RecordingEgress((302, {"location": "https://evil.test.invalid/x"}, b""))
        transport = BrokerTransport(support.verified_pin(), egress)
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        with self.assertRaises(RedirectRefused) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.REDIRECT_REFUSED)

    def test_client_surfaces_broker_timeout(self) -> None:
        egress = self.RecordingEgress(TimeoutError("slow"))
        transport = BrokerTransport(support.verified_pin(), egress)
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        with self.assertRaises(PossiblyBilledTimeout):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())


if __name__ == "__main__":
    unittest.main()
