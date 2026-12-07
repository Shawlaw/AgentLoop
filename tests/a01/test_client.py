"""Client orchestration tests: projection, deadlines, classification, secrets (R2)."""

from __future__ import annotations

import json
import unittest
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from unittest import mock

from agent_loop.providers.opencode_go import (
    DEFAULT_USER_AGENT,
    INFERENCE_PATH,
    MAX_TASK_DEPTH,
    MAX_TASK_NODES,
    MAX_RESPONSE_HEADERS,
    AuthBlocked,
    BrokerResponse,
    BrokerTransport,
    Capability,
    ConfigInvalid,
    DeadlineExceeded,
    LiveExecutionBlocked,
    MockTransport,
    ModelNotAllowed,
    OpenCodeGoClient,
    PossiblyBilledTimeout,
    ProtocolViolation,
    ProviderError,
    QuotaExhausted,
    QuotaPolicy,
    RateLimited,
    ReasonCode,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    SessionId,
    TaskResult,
    TransientUpstream,
    TransportTimeout,
    UnknownUsage,
    mask_capability,
    response_size,
)

from . import support

PAYLOAD = support.valid_payload()
GOLDEN_BODY = (
    b'{"model":"opencode-go/mock-model",'
    b'"task":{"prompt":"do work","task_id":"task-1"}}'
)

#: Aware datetimes whose UTC conversion overflows in either direction.
_UPPER_BOUNDARY = datetime(
    9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-23, minutes=-59))
)
_LOWER_BOUNDARY = datetime(
    1, 1, 1, 0, 0, 0, tzinfo=timezone(timedelta(hours=23, minutes=59))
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
        self.assertEqual(request.session, SessionId(support.SESSION_VALUE))
        # The session header is derived at broker handoff, never in the record.
        self.assertEqual(
            request.headers,
            {"content-type": "application/json", "user-agent": DEFAULT_USER_AGENT},
        )
        self.assertNotIn("x-opencode-session", request.headers)
        self.assertEqual(request.body, GOLDEN_BODY)

    def test_request_contains_no_credential_material(self) -> None:
        client, transport = make_client()
        client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        request = transport.requests[0]
        haystack = json.dumps(dict(request.headers)) + request.body.decode("ascii")
        self.assertNotIn(support.CANARY_API_KEY, haystack)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, haystack)
        self.assertNotIn(support.SESSION_VALUE, request.body.decode("ascii"))
        self.assertNotIn("authorization", request.headers)
        self.assertNotIn("cookie", request.headers)

    def test_session_is_minted_when_omitted(self) -> None:
        client, transport = make_client()
        client.run_task(PAYLOAD, None, support.capability())
        self.assertEqual(transport.requests[0].session, SessionId(support.SESSION_VALUE))

    def test_session_can_be_a_plain_string(self) -> None:
        client, _ = make_client()
        result = client.run_task(PAYLOAD, support.SESSION_VALUE, support.capability())
        self.assertEqual(result.session_id, support.SESSION_VALUE)

    def test_golden_body_serialization(self) -> None:
        client, transport = make_client()
        payload = {"model": support.MODEL, "task": {"prompt": "do work", "task_id": "task-1"}}
        client.run_task(payload, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(transport.requests[0].body, GOLDEN_BODY)

    def test_multiline_prompt_is_allowed(self) -> None:
        client, transport = make_client()
        payload = {"model": support.MODEL, "task": {"prompt": "line one\nline two"}}
        client.run_task(payload, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn(b"line one\\nline two", transport.requests[0].body)

    def test_repr_is_sanitized(self) -> None:
        client, transport = make_client()
        result = client.run_task(
            PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
        )
        rendered = repr(client)
        self.assertIn("pin=VERIFIED", rendered)
        self.assertNotIn(support.SESSION_VALUE, rendered)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, rendered)
        self.assertNotIn(support.SYNTHETIC_SHA256, rendered)
        self.assertNotIn("did the canary work", repr(result))
        self.assertNotIn(support.SESSION_VALUE, repr(result))
        self.assertNotIn("do work", repr(transport.requests[0]))


class ClientProjectionTests(unittest.TestCase):
    def run_payload(self, task: object, *, client=None):
        client = make_client()[0] if client is None else client
        return client.run_task(
            {"model": support.MODEL, "task": task},
            SessionId(support.SESSION_VALUE),
            support.capability(),
        )

    def test_credential_fields_are_rejected_before_egress(self) -> None:
        cases = [
            {"prompt": "x", "api_key": support.CANARY_API_KEY},
            {"prompt": "x", "apiKey": support.CANARY_API_KEY},
            {"prompt": "x", "meta": {"client_secret": support.CANARY_API_KEY}},
            {"prompt": "x", "items": [{"access_token": "canary"}]},
        ]
        for task in cases:
            with self.subTest(task=task):
                client, transport = make_client()
                with self.assertRaises(ProtocolViolation) as caught:
                    self.run_payload(task, client=client)
                self.assertIn("credential_field", caught.exception.detail)
                self.assertEqual(transport.requests, [])

    def test_capability_token_reflection_is_rejected_before_egress(self) -> None:
        token = support.CANARY_CAPABILITY_TOKEN
        for task in (
            {"prompt": f"please use {token}"},
            {"prompt": "x", "meta": {"notes": [token]}},
        ):
            with self.subTest(task=task):
                client, transport = make_client()
                with self.assertRaises(ProtocolViolation) as caught:
                    self.run_payload(task, client=client)
                self.assertIn("capability_reflection", caught.exception.detail)
                self.assertEqual(transport.requests, [])

    def test_non_string_keys_are_rejected(self) -> None:
        client, transport = make_client()
        with self.assertRaises(ProtocolViolation) as caught:
            self.run_payload({"prompt": "x", "1": "string", 1: "int"}, client=client)
        self.assertIn("key_type", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_unsupported_values_are_rejected(self) -> None:
        for value in (float("nan"), float("inf"), {1, 2}, b"bytes", object()):
            with self.subTest(value=type(value).__name__):
                client, transport = make_client()
                with self.assertRaises(ProtocolViolation):
                    self.run_payload({"prompt": "x", "value": value}, client=client)
                self.assertEqual(transport.requests, [])

    def test_depth_and_node_budgets_are_rejected(self) -> None:
        deep: dict[str, object] = {"leaf": "x"}
        for _ in range(MAX_TASK_DEPTH + 2):
            deep = {"nested": deep}
        client, transport = make_client()
        with self.assertRaises(ProtocolViolation) as caught:
            self.run_payload(deep, client=client)
        self.assertIn("depth", caught.exception.detail)
        self.assertEqual(transport.requests, [])

        too_many = {"prompt": "x", "items": list(range(MAX_TASK_NODES + 1))}
        client, transport = make_client()
        with self.assertRaises(ProtocolViolation) as caught:
            self.run_payload(too_many, client=client)
        self.assertIn("nodes", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_oversized_task_is_rejected_before_egress(self) -> None:
        client, transport = make_client(pin=support.verified_pin(max_request_bytes=64))
        with self.assertRaises(RequestTooLarge) as caught:
            self.run_payload({"prompt": "x" * 500}, client=client)
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertEqual(transport.requests, [])

    def test_capability_token_as_mapping_key_is_rejected(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        client, transport = make_client()
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(
                {"model": support.MODEL, "task": {"prompt": "x", token: "value"}},
                SessionId(support.SESSION_VALUE),
                capability,
            )
        self.assertIn("capability_reflection", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_capability_token_as_session_is_rejected(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        for session in (SessionId(token), token):
            with self.subTest(session=session):
                client, transport = make_client()
                capability = support.capability(token=token)
                with self.assertRaises(ProtocolViolation) as caught:
                    client.run_task(PAYLOAD, session, capability)
                self.assertIn("session.capability_reflection", caught.exception.detail)
                self.assertEqual(transport.requests, [])

    def test_capability_token_as_user_agent_is_rejected(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        client, transport = make_client(user_agent=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(
                PAYLOAD, SessionId(support.SESSION_VALUE), support.capability(token=token)
            )
        self.assertIn("user_agent.capability_reflection", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_capability_token_minted_as_session_is_rejected(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        client, transport = make_client(session_factory=lambda: SessionId(token))
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, None, support.capability(token=token))
        self.assertIn("session.capability_reflection", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_result_session_reflection_is_rejected(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        result = TaskResult(
            status="completed",
            summary="ok",
            files_changed=(),
            usage=support.usage_snapshot(),
            model=support.MODEL,
            session_id=token,
        )
        with self.assertRaises(ProtocolViolation) as caught:
            OpenCodeGoClient._reject_capability_reflection(result, token)
        self.assertIn("capability_reflection", caught.exception.detail)

    def test_lone_surrogate_key_is_rejected_before_egress(self) -> None:
        client, transport = make_client()
        with self.assertRaises(ProtocolViolation) as caught:
            self.run_payload({"prompt": "x", "\ud800bad": "value"}, client=client)
        self.assertIn("key_charset", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_oversized_integer_is_rejected_before_egress(self) -> None:
        client, transport = make_client()
        with self.assertRaises(ProtocolViolation) as caught:
            self.run_payload({"prompt": "x", "n": 10**5000}, client=client)
        self.assertIn("payload.integer", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_escape_heavy_task_is_rejected_before_egress(self) -> None:
        client, transport = make_client(pin=support.verified_pin(max_request_bytes=1024))
        with self.assertRaises(RequestTooLarge) as caught:
            self.run_payload({"prompt": "\x01" * 40_000}, client=client)
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertEqual(transport.requests, [])

    def test_request_budget_is_exact_compact_ascii_json(self) -> None:
        model = support.MODEL
        task = {"prompt": 'quote" slash\\ newline\n café 😀', "n": 12345}
        model_json = json.dumps(model, ensure_ascii=True, separators=(",", ":"))
        task_json = json.dumps(task, ensure_ascii=True, separators=(",", ":"))
        exact_body = (
            '{"model":' + model_json + ',"task":' + task_json + "}"
        ).encode("ascii")

        accepted_client, accepted_transport = make_client(
            pin=support.verified_pin(max_request_bytes=len(exact_body))
        )
        accepted_client.run_task(
            {"model": model, "task": task},
            SessionId(support.SESSION_VALUE),
            support.capability(),
        )
        self.assertEqual(accepted_transport.requests[0].body, exact_body)

        rejected_client, rejected_transport = make_client(
            pin=support.verified_pin(max_request_bytes=len(exact_body) - 1)
        )
        with self.assertRaises(RequestTooLarge):
            rejected_client.run_task(
                {"model": model, "task": task},
                SessionId(support.SESSION_VALUE),
                support.capability(),
            )
        self.assertEqual(rejected_transport.requests, [])

    def test_numeric_capability_token_in_payload_is_rejected(self) -> None:
        token = support.NUMERIC_CAPABILITY_TOKEN
        client, transport = make_client()
        capability = support.capability(token=token)
        payload = {"model": support.MODEL, "task": {"count": int(token)}}
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(payload, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("payload.capability_reflection", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_numeric_capability_token_in_model_is_rejected(self) -> None:
        token = support.NUMERIC_CAPABILITY_TOKEN
        model = f"opencode-go/{token}"
        pin = support.verified_pin(model_allowlist=[model])
        client, transport = make_client(pin=pin)
        capability = support.capability(token=token)
        payload = {"model": model, "task": {"prompt": "x"}}
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(payload, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("model.capability_reflection", caught.exception.detail)
        self.assertEqual(transport.requests, [])

    def test_capability_token_in_allowlisted_origin_is_rejected_before_dispatch(self) -> None:
        token = support.ALNUM_CAPABILITY_TOKEN
        pin = support.verified_pin(allowed_origins=[f"https://broker-{token}.test.invalid"])
        client, transport = make_client(pin=pin)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, support.session_id(), support.capability(token=token))
        self.assertEqual(caught.exception.detail, "origin.capability_reflection")
        self.assertNotIn(token, str(caught.exception))
        self.assertEqual(transport.requests, [])

    def test_numeric_capability_token_in_usage_counter_is_rejected(self) -> None:
        token = support.NUMERIC_CAPABILITY_TOKEN
        windows = [
            support.window("five_hour", int(token), int(token) + 1, "2026-12-07T13:00:00Z"),
            support.window("weekly", 10, 20, "2026-12-10T00:00:00Z"),
            support.window("monthly", 10, 20, "2027-01-01T00:00:00Z"),
        ]
        body = support.json_bytes(support.result_object(usage=support.usage_object(windows)))
        client, transport = make_client([support.success_response(body=body)])
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("result.capability_reflection", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_timestamp_capability_token_in_usage_reset_is_rejected(self) -> None:
        token = "2026-12-07T13:00:00+00:00"
        windows = [
            support.window("five_hour", 10, 100, token),
            support.window("weekly", 10, 100, "2026-12-10T00:00:00Z"),
            support.window("monthly", 10, 100, "2027-01-01T00:00:00Z"),
        ]
        body = support.json_bytes(
            support.result_object(usage=support.usage_object(windows))
        )
        client, transport = make_client([support.success_response(body=body)])
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("result.capability_reflection", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_fractional_z_capability_token_in_successful_usage_reset_is_rejected(self) -> None:
        token = "2026-12-07T13:00:00.123456Z"
        usage = support.usage_object([support.window(reset_at=token)])
        body = support.json_bytes(support.result_object(usage=usage))
        client, transport = make_client([support.success_response(body=body)])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, support.session_id(), support.capability(token=token))
        self.assertEqual(caught.exception.detail, "result.capability_reflection")
        self.assertNotIn(token, str(caught.exception))
        self.assertEqual(len(transport.requests), 1)

    def test_numeric_capability_token_in_remaining_is_rejected(self) -> None:
        token = support.NUMERIC_CAPABILITY_TOKEN
        windows = [
            support.window("five_hour", int(token), int(token) + 1, "2026-12-07T13:00:00Z"),
            support.window("weekly", 1, 2, "2026-12-10T00:00:00Z"),
            support.window("monthly", 1, 2, "2027-01-01T00:00:00Z"),
        ]
        body = support.json_bytes(
            support.result_object(usage=support.usage_object(windows))
        )
        client, transport = make_client([support.success_response(body=body)])
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("result.capability_reflection", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_numeric_capability_token_in_limit_is_rejected(self) -> None:
        token = support.NUMERIC_CAPABILITY_TOKEN
        windows = [
            support.window("five_hour", 0, int(token), "2026-12-07T13:00:00Z"),
            support.window("weekly", 1, 2, "2026-12-10T00:00:00Z"),
            support.window("monthly", 1, 2, "2027-01-01T00:00:00Z"),
        ]
        body = support.json_bytes(
            support.result_object(usage=support.usage_object(windows))
        )
        client, transport = make_client([support.success_response(body=body)])
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("result.capability_reflection", caught.exception.detail)
        self.assertEqual(len(transport.requests), 1)

    def test_oversized_envelope_is_rejected_before_task_serialization(self) -> None:
        import agent_loop.providers.opencode_go.client as client_module

        model = support.MODEL
        task = {"prompt": "x" * 32}
        model_json = json.dumps(model, ensure_ascii=True, separators=(",", ":"))
        task_json = json.dumps(task, ensure_ascii=True, separators=(",", ":"))
        envelope = len('{"model":') + len(model_json) + len(',"task":') + len("}")
        fragment = len(task_json)
        cap = envelope + fragment - 1
        # The fragment alone fits the cap; only the envelope pushes it over.
        self.assertLessEqual(fragment, cap)
        self.assertGreater(envelope + fragment, cap)

        client, transport = make_client(pin=support.verified_pin(max_request_bytes=cap))
        real_dumps = client_module.json.dumps
        calls: list[object] = []

        def spy(value, *args, **kwargs):
            calls.append(value)
            return real_dumps(value, *args, **kwargs)

        with mock.patch.object(client_module.json, "dumps", side_effect=spy):
            with self.assertRaises(RequestTooLarge):
                client.run_task(
                    {"model": model, "task": task},
                    SessionId(support.SESSION_VALUE),
                    support.capability(),
                )
        self.assertEqual(transport.requests, [])
        # Only the model fragment was (small) serialized; the task fragment was
        # rejected by the pre-serialization budget.
        self.assertEqual(calls, [model])

    def test_model_and_payload_shape_still_strict(self) -> None:
        client, transport = make_client()
        for payload in (
            [],
            {},
            {"model": support.MODEL},
            {"task": {}},
            {"model": support.MODEL, "task": {}, "extra": 1},
            {"model": 42, "task": {}},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ProtocolViolation):
                    client.run_task(  # type: ignore[arg-type]
                        payload, SessionId(support.SESSION_VALUE), support.capability()
                    )
        self.assertEqual(transport.requests, [])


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
        client, transport = make_client(clock=lambda: support.FIXED_NOW.replace(tzinfo=None))
        with self.assertRaises(ConfigInvalid):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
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

    def test_429_expired_usage_resets_require_manual_check(self) -> None:
        windows = [
            support.window("five_hour", 5, 100, "2026-12-07T11:00:00Z"),
            support.window("weekly", 500, 2000, "2026-12-07T11:30:00Z"),
            support.window("monthly", 9000, 10000, "2026-12-07T11:45:00Z"),
        ]
        body = json.dumps(support.usage_object(windows))
        client, _ = make_client(
            [support.response(429, body=body, headers={"content-type": "application/json"})]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("manual:1", caught.exception.detail)
        self.assertIn("retry_at:2026-12-07T12:01:00+00:00", caught.exception.detail)

    def test_429_usage_with_overflowing_reset_fails_closed(self) -> None:
        windows = [support.window("five_hour", 1, 100, "9999-12-31T23:59:59-23:59")]
        body = json.dumps(support.usage_object(windows))
        client, _ = make_client(
            [support.response(429, body=body, headers={"content-type": "application/json"})]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("manual:1", caught.exception.detail)

    def test_429_usage_with_invalid_offset_minutes_uses_manual_backoff(self) -> None:
        usage = support.usage_object([support.window(reset_at="2026-12-07T14:05:00+00:60")])
        response = support.response(
            429, body=support.json_bytes(usage), headers={"content-type": "application/json"}
        )
        client, transport = make_client([response])
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, support.session_id(), support.capability())
        self.assertEqual(caught.exception.detail, "retry_at:2026-12-07T12:01:00+00:00;manual:1")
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

    def test_response_body_over_limit_is_rejected_before_parse(self) -> None:
        client, _ = make_client(
            [support.success_response()],
            pin=support.verified_pin(max_response_bytes=16),
        )
        with self.assertRaises(ResponseTooLarge) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)

    def test_response_header_budget_is_included(self) -> None:
        # The body alone is inside the limit; only headers push the aggregate
        # over it, so a body-only client check cannot pass this test.
        body = support.json_bytes(support.small_result_object())
        limit = len(body) + 100
        self.assertLess(len(body), limit)
        response = BrokerResponse(
            status=200,
            headers={
                "content-type": "application/json",
                "x-pad-1": "A" * 80,
                "x-pad-2": "A" * 80,
            },
            body=body,
        )
        self.assertGreater(response_size(response), limit)
        client, _ = make_client([response], pin=support.verified_pin(max_response_bytes=limit))
        with self.assertRaises(ResponseTooLarge) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)

    def test_missing_usage_success_is_unknown_usage(self) -> None:
        body = support.json_bytes(support.missing_usage_result_object())
        for policy in (QuotaPolicy(), QuotaPolicy(success_requires_usage=False)):
            with self.subTest(success_requires_usage=policy.success_requires_usage):
                client, transport = make_client(
                    [support.success_response(body=body)], policy=policy
                )
                with self.assertRaises(UnknownUsage) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIs(caught.exception.reason, ReasonCode.UNKNOWN_USAGE)
                self.assertIn("usage.missing", caught.exception.detail)
                self.assertEqual(len(transport.requests), 1)

    def test_missing_usage_with_wrong_session_stays_protocol_violation(self) -> None:
        body = support.json_bytes(
            support.missing_usage_result_object(session_id="different-session-0001")
        )
        client, _ = make_client([support.success_response(body=body)])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)

    def test_missing_usage_with_invalid_fields_stays_protocol_violation(self) -> None:
        for overrides in (
            {"status": "done"},
            {"summary": "bad\nsummary"},
            {"files_changed": ["/etc/passwd"]},
            {"model": ""},
        ):
            with self.subTest(overrides=overrides):
                body = support.json_bytes(
                    support.missing_usage_result_object(**overrides)
                )
                client, transport = make_client([support.success_response(body=body)])
                with self.assertRaises(ProtocolViolation) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)
                self.assertEqual(len(transport.requests), 1)

    def test_missing_usage_with_unallowlisted_model_is_rejected(self) -> None:
        body = support.json_bytes(
            support.missing_usage_result_object(model=support.OTHER_MODEL)
        )
        client, transport = make_client([support.success_response(body=body)])
        with self.assertRaises(ModelNotAllowed):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(len(transport.requests), 1)

    def test_429_timestamp_token_in_usage_reset_is_not_exposed(self) -> None:
        token = "2026-12-07T13:05:00+00:00"
        body = json.dumps(
            support.usage_object([support.window("five_hour", 10, 100, token)])
        )
        client, transport = make_client(
            [
                support.response(
                    429, body=body, headers={"content-type": "application/json"}
                )
            ]
        )
        capability = support.capability(token=token)
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIn("retry_at.capability_reflection", caught.exception.detail)
        self.assertNotIn(token, str(caught.exception))
        self.assertEqual(len(transport.requests), 1)

    def test_429_fractional_z_capability_token_in_usage_reset_is_not_exposed(self) -> None:
        token = "2026-12-07T13:05:00.123456Z"
        usage = support.usage_object([support.window(reset_at=token)])
        response = support.response(
            429, body=support.json_bytes(usage), headers={"content-type": "application/json"}
        )
        client, transport = make_client([response])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, support.session_id(), support.capability(token=token))
        self.assertEqual(caught.exception.detail, "retry_at.capability_reflection")
        self.assertNotIn(token, str(caught.exception))
        self.assertEqual(len(transport.requests), 1)

    def test_429_capability_token_spanning_quota_detail_fields_is_not_exposed(self) -> None:
        cases = ((10, ReasonCode.RATE_LIMITED), (0, ReasonCode.QUOTA_EXHAUSTED))
        for remaining, quota_error in cases:
            window = support.window(remaining=remaining, reset_at="2026-12-07T13:05:00Z")
            body = support.json_bytes(support.usage_object([window]))
            response = support.response(429, body=body, headers={"content-type": "application/json"})
            for prefix in ("", f"{quota_error.value}:"):
                with self.subTest(quota_error=quota_error, prefix=prefix):
                    token = f"{prefix}retry_at:2026-12-07T13:05:00+00:00;manual:0"
                    client, transport = make_client([response])
                    with self.assertRaises(ProtocolViolation) as caught:
                        client.run_task(PAYLOAD, support.session_id(), support.capability(token=token))
                    self.assertEqual(caught.exception.detail, "retry_at.capability_reflection")
                    self.assertNotIn(token, str(caught.exception))
                    self.assertEqual(len(transport.requests), 1)

    def test_429_malformed_content_type_parameters_are_untrusted(self) -> None:
        body = json.dumps(support.usage_object())
        for content_type in (
            "application/json; charset=utf-8; charset=utf-8",
            'application/json; charset="utf-8',
        ):
            with self.subTest(content_type=content_type):
                client, _ = make_client(
                    [support.response(429, body=body, headers={"content-type": content_type})]
                )
                with self.assertRaises(RateLimited) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIn("manual:1", caught.exception.detail)

    def test_429_http_date_weekday_must_match_calendar(self) -> None:
        # 2026-12-07 is a Monday; other spellings/calendar-invalid dates are
        # untrusted and fall back to bounded backoff + manual review.
        for value in (
            "Tue, 07 Dec 2026 13:00:00 GMT",
            "Xyz, 07 Dec 2026 13:00:00 GMT",
            "Mon, 32 Dec 2026 13:00:00 GMT",
        ):
            with self.subTest(value=value):
                client, _ = make_client(
                    [support.response(429, headers={"retry-after": value})]
                )
                with self.assertRaises(RateLimited) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIn("manual:1", caught.exception.detail)

    def test_429_boundary_http_date_fails_closed(self) -> None:
        for value in (
            "Fri, 31 Dec 9999 23:59:59 GMT",
            "Mon, 07 Dec 9999 23:59:59 -2359",
            "Mon, 07 Dec 2026 12:00:00 GMT",
        ):
            with self.subTest(value=value):
                client, _ = make_client(
                    [support.response(429, headers={"retry-after": value})]
                )
                with self.assertRaises(RateLimited) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIn("manual:1", caught.exception.detail)

    def test_response_header_count_is_bounded(self) -> None:
        headers = {f"x-h-{index}": "v" for index in range(MAX_RESPONSE_HEADERS + 1)}
        headers["content-type"] = "application/json"
        response = support.success_response()
        # Simulate a custom transport bypassing construction-time validation.
        object.__setattr__(response, "headers", headers)
        client, _ = make_client([response])
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("headers:count", caught.exception.detail)

    def test_content_type_must_be_exact_json_essence(self) -> None:
        body = support.json_bytes(support.result_object())
        for content_type in (
            "application/json-patch+json",
            "application/jsonx",
            "application/json; charset=latin-1",
        ):
            with self.subTest(content_type=content_type):
                client, _ = make_client([support.success_response(body=body, content_type=content_type)])
                with self.assertRaises(ProtocolViolation) as caught:
                    client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
                self.assertIn("content_type", caught.exception.detail)

    def test_content_type_with_permitted_charset_is_accepted(self) -> None:
        client, _ = make_client(
            [support.success_response(content_type="application/json; charset=utf-8")]
        )
        result = client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(result.status.value, "completed")

    def test_usage_with_lookalike_content_type_is_not_trusted(self) -> None:
        body = json.dumps(support.usage_object())
        client, _ = make_client(
            [
                support.response(
                    429,
                    body=body,
                    headers={"content-type": "application/json-patch+json"},
                )
            ]
        )
        with self.assertRaises(RateLimited) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("manual:1", caught.exception.detail)

    def test_missing_content_type_is_rejected(self) -> None:
        client, _ = make_client(
            [
                BrokerResponse(
                    status=200, headers={}, body=support.json_bytes(support.result_object())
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

    def test_accepted_result_cannot_echo_capability_token(self) -> None:
        client, _ = make_client(
            [
                support.success_response(
                    body=support.json_bytes(
                        support.result_object(
                            summary=f"provider echoed {support.CANARY_CAPABILITY_TOKEN}"
                        )
                    )
                )
            ]
        )
        with self.assertRaises(ProtocolViolation) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIn("capability_reflection", caught.exception.detail)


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

    def test_custom_transport_provider_error_details_are_redacted(self) -> None:
        class RaisingTransport:
            def __init__(self, error: ProviderError) -> None:
                self.error = error
                self.calls = 0

            def send(self, request, *, deadline=None):
                self.calls += 1
                raise self.error

        canary = support.CANARY_CAPABILITY_TOKEN
        cases = (
            (ProtocolViolation(canary), ProtocolViolation, "transport.error"),
            (ProviderError(ReasonCode.DEADLINE_EXCEEDED, canary), DeadlineExceeded, "transport.deadline"),
            (PossiblyBilledTimeout(canary), PossiblyBilledTimeout, "transport.timeout"),
            (TransientUpstream(canary), TransientUpstream, "transport.error"),
        )
        for injected, expected_type, detail in cases:
            with self.subTest(reason=injected.reason):
                transport = RaisingTransport(injected)
                client, _ = make_client(transport=transport)
                with self.assertRaises(ProviderError) as caught:
                    client.run_task(PAYLOAD, support.SESSION_VALUE, support.capability())
                error = caught.exception
                self.assertNotIn(canary, str(error))
                self.assertNotIn(canary, repr(error.to_dict()))
                self.assertIsInstance(error, expected_type)
                self.assertIsNot(error, injected)
                self.assertIsNone(error.__context__)
                self.assertEqual(error.to_dict(), {"reason": injected.reason.value, "detail": detail})
                self.assertEqual(transport.calls, 1)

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

    def test_deadline_suppresses_transient_retry(self) -> None:
        clock = support.ManualClock()
        transport = _AdvancingTransport(clock, advance_seconds=31.0)
        client = OpenCodeGoClient(
            support.verified_pin(max_total_s=30.0),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(transport.calls, 1)

    def test_deadline_expired_before_transport_blocks_egress(self) -> None:
        clock = _JumpingClock()
        transport = _AdvancingTransport(support.ManualClock(), advance_seconds=0.0)
        client = OpenCodeGoClient(
            support.verified_pin(connect_timeout_s=0.5, max_total_s=1.0),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(transport.calls, 0)

    def test_exact_deadline_boundary_before_send_blocks_egress(self) -> None:
        clock = _ExactBoundaryClock()
        transport = _ClockTransport(
            support.ManualClock(), advance_seconds=0.0, outcome=support.response(500)
        )
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(transport.calls, 0)

    def test_late_success_after_deadline_is_refused(self) -> None:
        clock = support.ManualClock()
        transport = _ClockTransport(
            clock, advance_seconds=31.0, outcome=support.success_response()
        )
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(transport.calls, 1)

    def test_retry_due_exactly_at_deadline_is_suppressed(self) -> None:
        clock = support.ManualClock()
        transport = _ClockTransport(
            clock, advance_seconds=30.0, outcome=support.response(500)
        )
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(transport.calls, 1)

    def test_session_object_mutated_after_validation_is_ignored(self) -> None:
        original = SessionId(support.SESSION_VALUE)
        transport = _MutatingSessionTransport(original, [support.success_response()])
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        result = client.run_task(PAYLOAD, original, support.capability())
        # The detached snapshot is used for transport and response correlation.
        self.assertEqual(transport.requests[0].session.value, support.SESSION_VALUE)
        self.assertEqual(result.session_id, support.SESSION_VALUE)

    def test_pre_send_checks_use_one_clock_read(self) -> None:
        clock = _CountingClock()
        transport = _CapturingTransport(clock, support.success_response())
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        # capability pre-check + deadline construction + one combined loop read
        self.assertEqual(transport.reads_at_send, 3)

    def test_retry_suppressed_when_retry_check_crosses_deadline(self) -> None:
        deadline = support.FIXED_NOW + timedelta(seconds=30)
        fixed = support.FIXED_NOW
        # Fixed read order: cap pre-check, deadline calc, attempt-1 now,
        # post-send now, classify now, attempt-2 now -> attempt-2 read is
        # exactly the deadline and must suppress the retry.  A pre-fix client
        # reads the clock twice per iteration, so its loop-2 reads land later.
        clock = _SequenceClock(
            [fixed, fixed, fixed, fixed, fixed, deadline, fixed, deadline]
        )
        transport = MockTransport([support.response(500), support.success_response()])
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(len(transport.requests), 1)

    def test_boundary_clock_deadline_overflow_is_stable(self) -> None:
        clock = _MaxAfterCapabilityClock()
        transport = MockTransport([support.success_response()])
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(transport.requests, [])

    def test_capability_expiry_during_transient_is_auth_blocked(self) -> None:
        clock = support.ManualClock()
        capability = support.capability(
            expires_at=support.FIXED_NOW + timedelta(seconds=10)
        )
        transport = _ClockTransport(
            clock, advance_seconds=11.0, outcome=support.response(500)
        )
        client = OpenCodeGoClient(
            support.verified_pin(connect_timeout_s=5.0, max_total_s=30.0),
            transport,
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(AuthBlocked) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), capability)
        self.assertIs(caught.exception.reason, ReasonCode.AUTH_BLOCKED)
        self.assertEqual(transport.calls, 1)


class _AdvancingTransport:
    """Transport that advances the injected clock on every send."""

    def __init__(self, clock: support.ManualClock, advance_seconds: float) -> None:
        self.clock = clock
        self.advance_seconds = advance_seconds
        self.calls = 0

    def send(self, request, *, deadline=None):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.clock.advance(seconds=self.advance_seconds)
        return support.response(500)


class _ClockTransport:
    """Transport that advances the injected clock then replays one outcome."""

    def __init__(
        self, clock: support.ManualClock, *, advance_seconds: float, outcome: object
    ) -> None:
        self.clock = clock
        self.advance_seconds = advance_seconds
        self.outcome = outcome
        self.calls = 0

    def send(self, request, *, deadline=None):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.clock.advance(seconds=self.advance_seconds)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class _JumpingClock:
    """Clock that jumps forward after the deadline has been computed."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self.calls <= 2:
            return support.FIXED_NOW
        return support.FIXED_NOW + timedelta(seconds=10)


class _ExactBoundaryClock:
    """Clock that lands exactly on the pin-derived deadline at the attempt check."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self.calls <= 2:
            return support.FIXED_NOW
        return support.FIXED_NOW + timedelta(seconds=30)


class _CountingClock:
    """Fixed clock that counts reads."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return support.FIXED_NOW


class _CapturingTransport:
    """Returns one outcome and records how many clock reads preceded the send."""

    def __init__(self, clock: _CountingClock, outcome: object) -> None:
        self.clock = clock
        self.outcome = outcome
        self.calls = 0
        self.reads_at_send: int | None = None

    def send(self, request, *, deadline=None):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.reads_at_send = self.clock.calls
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class _SequenceClock:
    """Clock returning scripted values per read (last value repeats)."""

    def __init__(self, values: list[datetime]) -> None:
        self.values = values
        self.calls = 0

    def __call__(self):
        index = min(self.calls, len(self.values) - 1)
        self.calls += 1
        return self.values[index]


class _MaxAfterCapabilityClock:
    """Normal time for the capability pre-check, datetime.max afterwards."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self.calls == 1:
            return support.FIXED_NOW
        return datetime.max.replace(tzinfo=timezone.utc)


class _MutatingSessionTransport(MockTransport):
    """Mutates the caller-owned SessionId during send, then replays outcomes."""

    def __init__(self, original: SessionId, outcomes: Iterable[BrokerResponse | BaseException]) -> None:
        super().__init__(outcomes)
        self.original = original

    def send(self, request, *, deadline=None):  # type: ignore[override]
        object.__setattr__(self.original, "value", "attacker-session-0001")
        return super().send(request, deadline=deadline)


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
                expires_at=support.FIXED_NOW.replace(tzinfo=None),
                token=support.CANARY_CAPABILITY_TOKEN,
            )

    def test_clock_utc_conversion_overflow_is_stable(self) -> None:
        for moment in (_UPPER_BOUNDARY, _LOWER_BOUNDARY):
            with self.subTest(moment=moment):
                client, transport = make_client(clock=lambda m=moment: m)
                with self.assertRaises(ConfigInvalid) as caught:
                    client.run_task(
                        PAYLOAD, SessionId(support.SESSION_VALUE), support.capability()
                    )
                self.assertIn("clock.invalid", caught.exception.detail)
                self.assertEqual(transport.requests, [])

    def test_clock_with_out_of_range_utc_offset_is_stable(self) -> None:
        moment = support.FIXED_NOW.replace(tzinfo=support.OutOfRangeTimezone())
        client, transport = make_client(clock=support.FixedClock(moment))
        with self.assertRaises(ConfigInvalid) as caught:
            client.run_task(PAYLOAD, support.session_id(), support.capability())
        self.assertEqual(caught.exception.detail, "clock.invalid")
        self.assertEqual(transport.requests, [])

    def test_capability_expiry_utc_conversion_overflow_is_stable(self) -> None:
        for moment in (_UPPER_BOUNDARY, _LOWER_BOUNDARY):
            with self.subTest(moment=moment):
                with self.assertRaises(ConfigInvalid) as caught:
                    Capability(
                        task_id="task-1",
                        role="worker",
                        expires_at=moment,
                        token=support.CANARY_CAPABILITY_TOKEN,
                    )
                self.assertIn("capability.expires_at:range", caught.exception.detail)

    def test_capability_expiry_with_out_of_range_utc_offset_is_stable(self) -> None:
        moment = support.FIXED_NOW.replace(tzinfo=support.OutOfRangeTimezone())
        with self.assertRaises(ConfigInvalid) as caught:
            support.capability(expires_at=moment)
        self.assertEqual(caught.exception.detail, "capability.expires_at:range")

    def test_capability_repr_is_masked(self) -> None:
        capability = support.capability()
        rendered = repr(capability)
        self.assertEqual(rendered, "Capability(role=worker, task_id=task-can)")
        self.assertNotIn("task-canary-12345678", rendered)
        self.assertNotIn(support.CANARY_CAPABILITY_TOKEN, rendered)
        self.assertNotIn("2026-12-07", rendered)
        self.assertNotIn("expires", rendered)
        self.assertEqual(mask_capability(capability), "role=worker task=task-can")
        with self.assertRaises(ConfigInvalid):
            mask_capability("capability")  # type: ignore[arg-type]

    def test_capability_audit_representations_hide_token_in_role(self) -> None:
        token = "synthetic-role-token"
        for role in (token, f"worker-{token}"):
            with self.subTest(role=role):
                capability = Capability(
                    task_id="task-canary-12345678",
                    role=role,
                    expires_at=support.FIXED_NOW + timedelta(minutes=1),
                    token=token,
                )
                for render in (repr, mask_capability):
                    with self.subTest(render=render.__name__):
                        self.assertNotIn(token, render(capability))


class ClientBrokerTransportIntegrationTests(unittest.TestCase):
    def make_transport(self, egress, *, clock=None, pin=None):
        pin = support.verified_pin() if pin is None else pin
        return BrokerTransport(
            pin, egress, clock=support.FixedClock() if clock is None else clock
        )

    def test_client_over_broker_transport(self) -> None:
        body = support.json_bytes(support.result_object())
        egress = support.RecordingEgress((200, {"Content-Type": "application/json"}, body))
        transport = self.make_transport(egress)
        client = OpenCodeGoClient(
            support.verified_pin(),
            transport,
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        result = client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertEqual(result.status.value, "completed")
        self.assertEqual(len(egress.calls), 1)
        call = egress.calls[0]
        self.assertEqual(call["origin"], support.ORIGIN)
        self.assertEqual(call["body"], GOLDEN_BODY)
        self.assertEqual(call["headers"]["x-opencode-session"], support.SESSION_VALUE)
        self.assertEqual(call["connect_timeout_s"], 5.0)
        self.assertEqual(call["deadline"], support.FIXED_NOW + timedelta(seconds=30))

    def test_client_surfaces_broker_redirect_refusal(self) -> None:
        egress = support.RecordingEgress((302, {"location": "https://evil.test.invalid/x"}, b""))
        client = OpenCodeGoClient(
            support.verified_pin(),
            self.make_transport(egress),
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        with self.assertRaises(RedirectRefused) as caught:
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())
        self.assertIs(caught.exception.reason, ReasonCode.REDIRECT_REFUSED)

    def test_client_surfaces_broker_timeout(self) -> None:
        egress = support.RecordingEgress(TimeoutError("slow"))
        client = OpenCodeGoClient(
            support.verified_pin(),
            self.make_transport(egress),
            support.deterministic_session_factory(),
            support.FixedClock(),
        )
        with self.assertRaises(PossiblyBilledTimeout):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())

    def test_client_surfaces_broker_deadline(self) -> None:
        clock = support.ManualClock()
        egress = support.RecordingEgress(
            (200, {"content-type": "application/json"}, support.json_bytes(support.result_object())),
            on_send=lambda: clock.advance(seconds=31),
        )
        client = OpenCodeGoClient(
            support.verified_pin(max_total_s=30.0),
            self.make_transport(egress, clock=clock),
            support.deterministic_session_factory(),
            clock,
        )
        with self.assertRaises(DeadlineExceeded):
            client.run_task(PAYLOAD, SessionId(support.SESSION_VALUE), support.capability())


if __name__ == "__main__":
    unittest.main()
