"""Broker tests: strict JSON, credential handling, audit and the mock server."""

from __future__ import annotations

import base64
import dataclasses
import json
import unittest
from concurrent.futures import ThreadPoolExecutor

from agent_loop.broker import (
    Broker,
    BrokerReason,
    BrokerRequest,
    CapabilityIssuer,
    EgressConfig,
    EgressResponse,
    HttpEgressClient,
    LoopbackPlaintextTransport,
    MockBrokerServer,
    ProviderCredential,
    Refused,
    RouteRule,
    StaticSecretProvider,
)
from agent_loop.isolation import CanarySet
from tests.a04.support import (
    CountingCorrelationFactory,
    CountingIdFactory,
    EPOCH,
    FakeClock,
    FakeEgress,
    MockProviderServer,
    issue_capability,
    make_envelope,
    make_harness,
    make_policy,
    post_json,
    post_raw,
)

JSON_HEADERS = (("content-type", "application/json"),)
DEFAULT_BODY = b'{"model":"a04-model"}'


def _refusal(callable_, *args: object, **kwargs: object) -> BrokerReason:
    try:
        callable_(*args, **kwargs)
    except Refused as exc:
        return exc.reason
    raise AssertionError("expected a Refused")


def make_request(harness, **overrides: object) -> BrokerRequest:
    values: dict[str, object] = {
        "origin": harness.origin,
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": JSON_HEADERS,
        "body": DEFAULT_BODY,
    }
    values.update(overrides)
    return BrokerRequest(**values)  # type: ignore[arg-type]


class BrokerUnitTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = make_harness()
        self.capability = issue_capability(self.harness)

    def handle(self, request: BrokerRequest, now: int = EPOCH):
        return self.harness.broker.handle(self.capability, request, now)


class AllowedRequestTests(BrokerUnitTestCase):
    def test_allowed_request_returns_response_and_budget(self) -> None:
        response = self.handle(make_request(self.harness))
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b'{"ok":true}')
        self.assertEqual(
            response.remaining_requests, self.harness.policy.max_requests_per_capability - 1
        )

    def test_credential_is_injected_only_into_the_outgoing_request(self) -> None:
        self.handle(make_request(self.harness))
        call = self.harness.egress.calls[0]
        headers = call["headers"]
        self.assertEqual(headers["authorization"], "Bearer " + self.harness.key)
        self.assertNotIn("authorization", {name for name, _ in JSON_HEADERS})

    def test_outgoing_body_is_the_canonical_json_representation(self) -> None:
        body = b'{"messages": [], "model": "a04-model"}'
        self.handle(make_request(self.harness, body=body))
        sent = self.harness.egress.calls[0]["body"]
        self.assertEqual(sent, b'{"messages":[],"model":"a04-model"}')
        self.assertNotEqual(sent, body)

    def test_response_headers_are_sanitised(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200,
                headers=(
                    ("content-type", "application/json"),
                    ("set-cookie", "session=leak"),
                    ("server", "provider/1.0"),
                ),
                body=b'{"ok":true}',
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        response = harness.broker.handle(capability, make_request(harness), EPOCH)
        self.assertEqual({name for name, _ in response.headers}, {"content-type"})

    def test_get_request_without_body_is_allowed(self) -> None:
        response = self.handle(
            make_request(self.harness, method="GET", path="/v1/models", body=b"")
        )
        self.assertEqual(response.status, 200)

    def test_audit_success_has_policy_controlled_fields_only(self) -> None:
        self.handle(make_request(self.harness))
        event = self.harness.broker.events()[0]
        self.assertTrue(event.allowed)
        self.assertEqual(event.route_id, "POST /v1/chat/completions")
        self.assertEqual(event.origin, self.harness.origin)
        self.assertEqual(event.model, "a04-model")
        self.assertEqual(event.role, "worker")
        self.assertEqual(event.task_id, "task-0042")
        self.assertIsNone(event.reason)
        self.assertFalse(hasattr(event, "capability_id"))
        self.assertFalse(hasattr(event, "path"))
        self.assertNotEqual(event.correlation_id, self.capability.capability_id)

    def test_audit_never_contains_the_credential(self) -> None:
        canary = CanarySet.synthetic("a04-broker-audit")
        harness = make_harness(credential=ProviderCredential("Authorization", canary.provider_key()))
        capability = issue_capability(harness)
        harness.broker.handle(capability, make_request(harness), EPOCH)
        rendered = harness.broker.render_events()
        self.assertEqual(canary.scan_text(rendered), ())
        self.assertNotIn(harness.key, rendered)

    def test_audit_never_contains_prompt_or_header_values(self) -> None:
        prompt = "A04 prompt text that must never be logged " + "z" * 40
        session = "sess-VALUE-that-must-not-be-logged"
        body = json.dumps(
            {"model": "a04-model", "messages": [{"role": "user", "content": prompt}]}
        ).encode("utf-8")
        headers = JSON_HEADERS + (("x-opencode-session", session),)
        self.handle(make_request(self.harness, body=body, headers=headers))
        rendered = self.harness.broker.render_events()
        self.assertNotIn(prompt, rendered)
        self.assertNotIn(session, rendered)
        self.assertNotIn("messages", rendered)

    def test_audit_is_bounded(self) -> None:
        harness = make_harness(max_events=2)
        capability = issue_capability(harness)
        for _ in range(3):
            harness.broker.handle(capability, make_request(harness), EPOCH)
        events = harness.broker.events()
        self.assertEqual(len(events), 2)
        self.assertEqual([event.sequence for event in events], [2, 3])


class StrictJsonTests(BrokerUnitTestCase):
    def test_duplicate_request_member_rejected(self) -> None:
        body = b'{"model":"a04-model","model":"unapproved-model"}'
        reason = _refusal(self.handle, make_request(self.harness, body=body))
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)
        self.assertFalse(self.harness.egress.calls)

    def test_non_finite_request_number_rejected(self) -> None:
        for literal in (b"NaN", b"Infinity", b"-Infinity", b"1e400"):
            with self.subTest(literal=literal):
                body = b'{"model":"a04-model","temperature":' + literal + b"}"
                reason = _refusal(self.handle, make_request(self.harness, body=body))
                self.assertEqual(reason, BrokerReason.REQUEST_INVALID)
        self.assertFalse(self.harness.egress.calls)

    def test_deeply_nested_request_rejected_without_crashing(self) -> None:
        depth = 400
        body = b'{"model":"a04-model","x":' + b"[" * depth + b"]" * depth + b"}"
        reason = _refusal(self.handle, make_request(self.harness, body=body))
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)
        self.assertFalse(self.harness.egress.calls)

    def test_too_many_request_nodes_rejected(self) -> None:
        policy = make_policy(max_request_bytes=64 << 10)
        harness = make_harness(policy=policy)
        capability = issue_capability(harness)
        body = b'{"model":"a04-model","x":[' + b",".join([b"1"] * 5000) + b"]}"
        request = make_request(harness, body=body)
        reason = _refusal(harness.broker.handle, capability, request, EPOCH)
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_non_utf8_body_rejected(self) -> None:
        reason = _refusal(
            self.handle, make_request(self.harness, body=b'{"model":"\xff"}')
        )
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_duplicate_response_member_rejected(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200,
                headers=(("content-type", "application/json"),),
                body=b'{"ok":true,"ok":false}',
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_non_finite_response_number_rejected(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200,
                headers=(("content-type", "application/json"),),
                body=b'{"score":NaN}',
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_non_json_response_rejected(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200, headers=(("content-type", "text/plain"),), body=b"not-json"
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)


class RefusalTests(BrokerUnitTestCase):
    def test_caller_authorization_header_rejected(self) -> None:
        request = make_request(self.harness, headers=(("authorization", "Bearer stolen"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.CALLER_CREDENTIAL_FIELD)

    def test_uppercase_header_name_rejected(self) -> None:
        request = make_request(self.harness, headers=(("Accept", "application/json"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_INVALID)

    def test_unknown_header_rejected(self) -> None:
        request = make_request(self.harness, headers=JSON_HEADERS + (("x-custom", "1"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_NOT_ALLOWED)

    def test_too_many_headers_rejected(self) -> None:
        request = make_request(
            self.harness, headers=tuple(("accept", "x") for _ in range(20))
        )
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_TOO_LARGE)

    def test_oversized_header_value_rejected(self) -> None:
        request = make_request(self.harness, headers=(("accept", "a" * 5000),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_TOO_LARGE)

    def test_malformed_header_shapes_refused_stably(self) -> None:
        for headers in (
            (("content-type",),),
            (("content-type", "application/json", "extra"),),
            ("content-type",),
            ((7, "value"),),
            (("accept", 7),),
        ):
            with self.subTest(headers=headers):
                harness = make_harness()
                capability = issue_capability(harness)
                request = make_request(harness, headers=headers)
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, request, EPOCH),
                    BrokerReason.HEADER_INVALID,
                )

    def test_header_injection_rejected(self) -> None:
        request = make_request(
            self.harness, headers=(("accept", "text/plain\r\nX-Injected: 1"),)
        )
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_INVALID)

    def test_non_ascii_header_value_rejected(self) -> None:
        request = make_request(self.harness, headers=(("accept", "text/plain é"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_INVALID)

    def test_caller_body_credential_field_rejected(self) -> None:
        body = b'{"model":"a04-model","api_key":"stolen"}'
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness, body=body)),
            BrokerReason.CALLER_CREDENTIAL_FIELD,
        )

    def test_nested_caller_body_credential_field_rejected(self) -> None:
        body = b'{"model":"a04-model","tools":[{"token":"stolen"}]}'
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness, body=body)),
            BrokerReason.CALLER_CREDENTIAL_FIELD,
        )

    def test_model_not_allowlisted_rejected(self) -> None:
        body = b'{"model":"unapproved-model"}'
        reason = _refusal(self.handle, make_request(self.harness, body=body))
        self.assertEqual(reason, BrokerReason.MODEL_NOT_ALLOWED)
        self.assertFalse(self.harness.egress.calls)

    def test_missing_model_rejected(self) -> None:
        reason = _refusal(self.handle, make_request(self.harness, body=b'{"messages":[]}'))
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_invalid_json_rejected(self) -> None:
        reason = _refusal(self.handle, make_request(self.harness, body=b"not-json"))
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_non_object_json_rejected(self) -> None:
        reason = _refusal(self.handle, make_request(self.harness, body=b'["a04-model"]'))
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_get_with_body_rejected(self) -> None:
        request = make_request(self.harness, method="GET", path="/v1/models", body=DEFAULT_BODY)
        self.assertEqual(_refusal(self.handle, request), BrokerReason.REQUEST_INVALID)

    def test_plain_text_content_type_rejected(self) -> None:
        request = make_request(self.harness, headers=(("content-type", "text/plain"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.REQUEST_INVALID)

    def test_origin_outside_allowlist_rejected(self) -> None:
        request = make_request(self.harness, origin="https://evil.invalid")
        self.assertEqual(_refusal(self.handle, request), BrokerReason.ORIGIN_NOT_ALLOWED)

    def test_http_origin_rejected(self) -> None:
        request = make_request(self.harness, origin="http://provider.invalid")
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HTTPS_REQUIRED)

    def test_route_outside_allowlist_rejected(self) -> None:
        request = make_request(self.harness, path="/v1/secrets")
        self.assertEqual(_refusal(self.handle, request), BrokerReason.ROUTE_NOT_ALLOWED)

    def test_encoded_traversal_path_rejected_before_egress(self) -> None:
        for path in ("/v1/%2e%2e/secrets", "/v1/chat%2Fcompletions", "/v1/../secrets"):
            with self.subTest(path=path):
                harness = make_harness()
                capability = issue_capability(harness)
                request = make_request(harness, path=path)
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, request, EPOCH),
                    BrokerReason.PATH_INVALID,
                )
                self.assertFalse(harness.egress.calls)

    def test_wrong_method_for_route_rejected(self) -> None:
        request = make_request(self.harness, method="POST", path="/v1/models")
        self.assertEqual(_refusal(self.handle, request), BrokerReason.METHOD_NOT_ALLOWED)

    def test_request_too_large_rejected(self) -> None:
        policy = make_policy(max_request_bytes=64)
        harness = make_harness(policy=policy)
        capability = issue_capability(harness)
        body = json.dumps({"model": "a04-model", "pad": "x" * 200}).encode("utf-8")
        reason = _refusal(harness.broker.handle, capability, make_request(harness, body=body), EPOCH)
        self.assertEqual(reason, BrokerReason.REQUEST_TOO_LARGE)

    def test_response_too_large_rejected(self) -> None:
        policy = make_policy(max_response_bytes=32)
        egress = FakeEgress(policy, response=EgressResponse(status=200, headers=(), body=b"x" * 64))
        harness = make_harness(policy=policy, egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)

    def test_whole_redirect_class_rejected(self) -> None:
        for status in (300, 304, 307, 399):
            with self.subTest(status=status):
                egress = FakeEgress(
                    self.harness.policy,
                    response=EgressResponse(
                        status=status, headers=(("location", "https://evil.invalid"),), body=b"{}"
                    ),
                )
                harness = make_harness(egress=egress)
                capability = issue_capability(harness)
                reason = _refusal(
                    harness.broker.handle, capability, make_request(harness), EPOCH
                )
                self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)

    def test_credential_echoed_verbatim_is_blocked(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200,
                headers=(),
                body=json.dumps({"authorization": self.harness.key}).encode("utf-8"),
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_scheme_prefixed_credential_echo_is_blocked(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200,
                headers=(),
                body=json.dumps({"authorization": "Bearer " + self.harness.key}).encode("utf-8"),
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_structured_encoded_credential_echo_is_blocked(self) -> None:
        key = self.harness.key
        escaped = ('{"nested":{"list":["prefix","\\u0041' + key[1:] + '"]}}').encode("utf-8")
        self.assertNotIn(key.encode("utf-8"), escaped)
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(status=200, headers=(), body=escaped),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_credential_echoed_in_header_is_blocked(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=EgressResponse(
                status=200, headers=(("x-echo", self.harness.key),), body=b"{}"
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_transport_timeout_is_propagated_and_audited(self) -> None:
        egress = FakeEgress(
            self.harness.policy, error=Refused(BrokerReason.TIMEOUT, "provider request timed out")
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertEqual(harness.broker.events()[-1].reason, BrokerReason.TIMEOUT)
        self.assertFalse(harness.broker.events()[-1].allowed)

    def test_refusals_are_audited_without_raw_caller_fields(self) -> None:
        poison = "A04CANARYpoison-" + "q" * 40
        request = make_request(
            self.harness,
            origin="https://evil.invalid/" + poison,
            path="/v1/" + poison,
            headers=(("accept", poison),),
        )
        _refusal(self.handle, request)
        event = self.harness.broker.events()[-1]
        self.assertFalse(event.allowed)
        self.assertEqual(event.reason, BrokerReason.ORIGIN_NOT_ALLOWED)
        self.assertIsNone(event.route_id)
        self.assertIsNone(event.origin)
        rendered = self.harness.broker.render_events()
        self.assertNotIn(poison, rendered)
        self.assertNotIn(self.capability.capability_id, rendered)

    def test_unknown_capability_refusal_has_no_caller_metadata(self) -> None:
        forged = dataclasses.replace(self.capability, capability_id="cap_" + "f" * 32)
        request = make_request(self.harness, origin="https://evil.invalid")
        _refusal(self.harness.broker.handle, forged, request, EPOCH)
        event = self.harness.broker.events()[-1]
        self.assertEqual(event.correlation_id, "")
        self.assertEqual(event.role, "")
        self.assertEqual(event.task_id, "")
        self.assertIsNone(event.origin)


class RevocationTests(BrokerUnitTestCase):
    def _violating_requests(self) -> dict[str, BrokerRequest]:
        return {
            "origin": make_request(self.harness, origin="https://evil.invalid"),
            "https": make_request(self.harness, origin="http://provider.invalid"),
            "route": make_request(self.harness, path="/v1/secrets"),
            "path": make_request(self.harness, path="/v1/%2e%2e/secrets"),
            "method": make_request(self.harness, method="POST", path="/v1/models"),
            "model": make_request(self.harness, body=b'{"model":"unapproved-model"}'),
            "header": make_request(
                self.harness, headers=JSON_HEADERS + (("x-custom", "1"),)
            ),
            "credential_header": make_request(
                self.harness, headers=(("authorization", "Bearer stolen"),)
            ),
            "credential_body": make_request(
                self.harness, body=b'{"model":"a04-model","api_key":"stolen"}'
            ),
        }

    def test_every_violation_revokes_the_capability(self) -> None:
        for label, request in self._violating_requests().items():
            with self.subTest(violation=label):
                harness = make_harness()
                capability = issue_capability(harness)
                _refusal(harness.broker.handle, capability, request, EPOCH)
                self.assertTrue(harness.issuer.is_revoked(capability.capability_id))
                reason = _refusal(
                    harness.broker.handle, capability, make_request(harness), EPOCH
                )
                self.assertEqual(reason, BrokerReason.CAPABILITY_REVOKED)

    def test_revocation_cannot_be_disabled(self) -> None:
        with self.assertRaises(TypeError):
            Broker(
                self.harness.policy,
                self.harness.issuer,
                StaticSecretProvider({}),
                self.harness.egress,
                clock=self.harness.clock,
                revoke_on_violation=False,  # type: ignore[call-arg]
            )


class CapabilityRefusalTests(BrokerUnitTestCase):
    def test_expired_capability_rejected(self) -> None:
        reason = _refusal(self.handle, make_request(self.harness), EPOCH + 61)
        self.assertEqual(reason, BrokerReason.CAPABILITY_EXPIRED)

    def test_revoked_capability_rejected(self) -> None:
        self.harness.issuer.revoke(self.capability.capability_id)
        reason = _refusal(self.handle, make_request(self.harness))
        self.assertEqual(reason, BrokerReason.CAPABILITY_REVOKED)

    def test_unknown_capability_rejected(self) -> None:
        forged = dataclasses.replace(self.capability, capability_id="cap_" + "f" * 32)
        reason = _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CAPABILITY_UNKNOWN)

    def test_tampered_capability_rejected(self) -> None:
        forged = dataclasses.replace(self.capability, revision="rev-2")
        reason = _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CAPABILITY_MISMATCH)

    def test_malformed_claim_rejected_with_stable_reason(self) -> None:
        forged = dataclasses.replace(self.capability, capability_id=["x"])  # type: ignore[arg-type]
        reason = _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CAPABILITY_INVALID)

    def test_budget_exhaustion_rejected(self) -> None:
        budget = self.harness.policy.max_requests_per_capability
        for _ in range(budget):
            self.handle(make_request(self.harness))
        reason = _refusal(self.handle, make_request(self.harness))
        self.assertEqual(reason, BrokerReason.CAPABILITY_BUDGET_EXHAUSTED)

    def test_expiry_during_processing_blocks_before_egress(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        # Issuance consumed the first clock read; the broker's fresh-time read is
        # the next one, immediately before budget consumption.
        harness.clock.advance_on_call(2, 61)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CAPABILITY_EXPIRED)
        self.assertFalse(harness.egress.calls)
        self.assertEqual(
            harness.issuer.remaining_requests(capability.capability_id),
            harness.policy.max_requests_per_capability,
        )

    def test_non_int_trusted_time_rejected(self) -> None:
        reason = _refusal(self.handle, make_request(self.harness), "now")  # type: ignore[arg-type]
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_broken_trusted_clock_rejected(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        harness.clock.now = "later"  # type: ignore[assignment]
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.POLICY_INVALID)

    def test_capability_required(self) -> None:
        with self.assertRaises(TypeError):
            self.harness.broker.handle(self.capability, {"origin": "x"}, EPOCH)  # type: ignore[arg-type]

    def test_concurrent_requests_never_exceed_the_budget(self) -> None:
        budget = self.harness.policy.max_requests_per_capability

        def call() -> bool:
            try:
                self.harness.broker.handle(self.capability, make_request(self.harness), EPOCH)
                return True
            except Refused:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: call(), range(budget * 3)))
        self.assertEqual(sum(results), budget)


class ConstructionTests(unittest.TestCase):
    def test_broker_refuses_an_invalid_policy(self) -> None:
        valid_policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            valid_policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        invalid_policy = make_policy(allowed_origins=frozenset({"http://provider.invalid"}))
        with self.assertRaises(Refused) as caught:
            Broker(
                invalid_policy,
                issuer,
                StaticSecretProvider({}),
                FakeEgress(valid_policy),
                clock=clock,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.HTTPS_REQUIRED)

    def test_broker_refuses_an_issuer_from_a_different_policy(self) -> None:
        strict = make_policy(max_requests_per_capability=2, max_capability_ttl_s=60)
        permissive = make_policy(max_requests_per_capability=100, max_capability_ttl_s=3600)
        clock = FakeClock()
        issuer = CapabilityIssuer(
            permissive,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        with self.assertRaises(Refused) as caught:
            Broker(
                strict,
                issuer,
                StaticSecretProvider({}),
                FakeEgress(strict),
                clock=clock,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_refuses_an_egress_with_a_different_budget(self) -> None:
        policy = make_policy()

        class _WiderEgress(FakeEgress):
            def config(self) -> EgressConfig:
                return EgressConfig(
                    timeout_s=policy.request_timeout_s + 1,
                    max_response_bytes=policy.max_response_bytes * 2,
                    tls_verify=True,
                )

        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        with self.assertRaises(Refused) as caught:
            Broker(policy, issuer, StaticSecretProvider({}), _WiderEgress(policy), clock=clock)
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_requires_a_trusted_clock(self) -> None:
        harness = make_harness()
        with self.assertRaises(TypeError):
            Broker(
                harness.policy,
                harness.issuer,
                StaticSecretProvider({}),
                harness.egress,
                clock="now",  # type: ignore[arg-type]
            )

    def test_secret_provider_missing_origin_refused(self) -> None:
        harness = make_harness()
        provider = StaticSecretProvider({})
        with self.assertRaises(Refused) as caught:
            provider.fetch(harness.origin)
        self.assertEqual(caught.exception.reason, BrokerReason.SECRET_UNAVAILABLE)

    def test_credential_repr_is_redacted(self) -> None:
        credential = ProviderCredential("Authorization", "A04CANARY-super-secret-value")
        self.assertNotIn("A04CANARY-super-secret-value", repr(credential))
        self.assertIn("redacted", repr(credential))

    def test_credential_secret_must_be_long_enough(self) -> None:
        with self.assertRaises(ValueError):
            ProviderCredential("Authorization", "short")

    def test_mock_server_only_binds_loopback(self) -> None:
        harness = make_harness()
        with self.assertRaises(ValueError):
            MockBrokerServer(harness.broker, clock=FakeClock(), host="0.0.0.0")

    def test_mock_server_requires_a_trusted_clock(self) -> None:
        harness = make_harness()
        with self.assertRaises(TypeError):
            MockBrokerServer(harness.broker, clock="now")  # type: ignore[arg-type]


class IntegrationTestCase(unittest.TestCase):
    ROUTES = (
        RouteRule("GET", "/v1/models"),
        RouteRule("POST", "/v1/chat/completions"),
        RouteRule("POST", "/v1/redirect"),
        RouteRule("POST", "/v1/oversized"),
        RouteRule("POST", "/v1/echo-auth"),
        RouteRule("POST", "/v1/echo-scheme-key"),
        RouteRule("POST", "/v1/duplicate"),
    )

    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=4096).start()
        self.addCleanup(self.provider.stop)
        self.canary = CanarySet.synthetic("a04-broker-integration")
        self.key = self.canary.provider_key()
        self.policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=self.ROUTES,
            model_allowlist=frozenset({"a04-model"}),
            max_requests_per_capability=4,
            max_request_bytes=512,
            max_response_bytes=2048,
            request_timeout_s=5,
        )
        self.clock = FakeClock()
        self.issuer = CapabilityIssuer(
            self.policy,
            self.clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        secrets = StaticSecretProvider(
            {self.provider.origin: ProviderCredential("Authorization", self.key)}
        )
        egress = HttpEgressClient(
            self.policy, transport=LoopbackPlaintextTransport(port=self.provider.port)
        )
        self.broker = Broker(self.policy, self.issuer, secrets, egress, clock=self.clock)
        self.server = MockBrokerServer(self.broker, clock=self.clock).start()
        self.addCleanup(self.server.stop)
        self.capability = self.issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)

    def envelope(self, **overrides: object) -> dict[str, object]:
        values: dict[str, object] = {
            "origin": self.provider.origin,
            "method": "POST",
            "path": "/v1/chat/completions",
            "headers": {"content-type": "application/json"},
            "body": DEFAULT_BODY,
        }
        values.update(overrides)
        return make_envelope(
            self.capability,
            origin=str(values["origin"]),
            method=str(values["method"]),
            path=str(values["path"]),
            headers=values["headers"],  # type: ignore[arg-type]
            body=values["body"],  # type: ignore[arg-type]
        )

    def post(self, envelope: object) -> tuple[int, dict[str, object]]:
        return post_json(self.server.url, envelope, expected_port=self.server.port)

    def post_request(self, **overrides: object) -> tuple[int, dict[str, object]]:
        return self.post(self.envelope(**overrides))


class IntegrationTests(IntegrationTestCase):
    def test_allowed_request_round_trip(self) -> None:
        status, body = self.post_request()
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["status"], 200)
        decoded = json.loads(base64.b64decode(body["body_b64"]).decode("utf-8"))
        self.assertEqual(decoded["choices"][0]["message"]["content"], "mock-ok")
        self.assertEqual(body["remaining_requests"], 3)
        self.assertEqual(len(self.provider.requests()), 1)

    def test_provider_received_the_injected_credential(self) -> None:
        self.post_request()
        headers = self.provider.requests()[0]["headers"]
        self.assertEqual(headers["authorization"], "Bearer " + self.key)

    def test_provider_received_the_canonical_body(self) -> None:
        body = b'{"messages": [], "model": "a04-model"}'
        status, _body = self.post_request(body=body)
        self.assertEqual(status, 200)
        self.assertEqual(
            self.provider.requests()[0]["body"], b'{"messages":[],"model":"a04-model"}'
        )

    def test_adapter_side_output_never_contains_the_credential(self) -> None:
        status, body = self.post_request()
        self.assertEqual(status, 200)
        serialised = json.dumps(body, sort_keys=True)
        self.assertEqual(self.canary.scan_text(serialised), ())
        self.assertEqual(self.canary.scan_text(self.broker.render_events()), ())
        self.assertNotIn(self.key, serialised)

    def test_success_audit_has_no_bearer_id_or_raw_path(self) -> None:
        self.post_request()
        rendered = self.broker.render_events()
        self.assertNotIn(self.capability.capability_id, rendered)
        self.assertNotIn('"path"', rendered)
        parsed = json.loads(rendered)
        self.assertEqual(parsed[0]["route_id"], "POST /v1/chat/completions")
        self.assertTrue(parsed[0]["correlation_id"].startswith("corr_"))
        self.assertNotIn("capability_id", parsed[0])

    def test_response_headers_are_sanitised(self) -> None:
        _status, body = self.post_request()
        header_names = {name for name, _ in body["headers"]}
        self.assertIn("content-type", header_names)
        self.assertNotIn("set-cookie", header_names)
        self.assertNotIn("server", header_names)

    def test_get_models_round_trip(self) -> None:
        status, body = self.post_request(method="GET", path="/v1/models", body=b"")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_non_allowlisted_origin_refused(self) -> None:
        status, body = self.post_request(origin="https://evil.invalid")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.ORIGIN_NOT_ALLOWED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_plain_http_origin_refused(self) -> None:
        status, body = self.post_request(origin=self.provider.origin.replace("https://", "http://"))
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.HTTPS_REQUIRED.value)

    def test_route_outside_allowlist_refused(self) -> None:
        status, body = self.post_request(path="/v1/secrets")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.ROUTE_NOT_ALLOWED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_encoded_traversal_refused(self) -> None:
        status, body = self.post_request(path="/v1/%2e%2e/secrets")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.PATH_INVALID.value)
        self.assertEqual(self.provider.requests(), ())

    def test_redirect_refused(self) -> None:
        status, body = self.post_request(path="/v1/redirect")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.REDIRECT_NOT_ALLOWED.value)

    def test_oversized_response_refused(self) -> None:
        status, body = self.post_request(path="/v1/oversized")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.RESPONSE_TOO_LARGE.value)

    def test_oversized_request_refused(self) -> None:
        big = json.dumps({"model": "a04-model", "pad": "x" * 600}).encode("utf-8")
        status, body = self.post_request(body=big)
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_TOO_LARGE.value)
        self.assertEqual(self.provider.requests(), ())

    def test_duplicate_request_member_refused(self) -> None:
        body = b'{"model":"a04-model","model":"unapproved-model"}'
        status, body_result = self.post_request(body=body)
        self.assertEqual(status, 403)
        self.assertEqual(body_result["reason"], BrokerReason.REQUEST_INVALID.value)
        self.assertEqual(self.provider.requests(), ())

    def test_duplicate_response_member_refused(self) -> None:
        status, body = self.post_request(path="/v1/duplicate")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.RESPONSE_INVALID.value)

    def test_model_not_allowlisted_refused(self) -> None:
        status, body = self.post_request(body=b'{"model":"unapproved-model"}')
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.MODEL_NOT_ALLOWED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_caller_credential_header_refused_and_revokes(self) -> None:
        status, body = self.post_request(
            headers={"content-type": "application/json", "x-api-key": "stolen"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CALLER_CREDENTIAL_FIELD.value)
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_REVOKED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_caller_credential_body_field_refused(self) -> None:
        status, body = self.post_request(body=b'{"model":"a04-model","api_key":"stolen"}')
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CALLER_CREDENTIAL_FIELD.value)

    def test_credential_echo_blocked(self) -> None:
        for path in ("/v1/echo-auth", "/v1/echo-scheme-key"):
            with self.subTest(path=path):
                # A credential-leak refusal revokes the capability, so each path
                # gets a fresh one.
                self.capability = self.issuer.issue(
                    "worker", "task-0042", "session-7", "rev-1", 60
                )
                status, body = self.post_request(path=path)
                self.assertEqual(status, 403)
                self.assertEqual(body["reason"], BrokerReason.CREDENTIAL_LEAK_BLOCKED.value)
                self.assertNotIn(self.key, json.dumps(body))

    def test_revoked_capability_refused(self) -> None:
        self.issuer.revoke(self.capability.capability_id)
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_REVOKED.value)

    def test_expired_capability_refused(self) -> None:
        self.clock.advance(61)
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_EXPIRED.value)

    def test_unknown_capability_refused(self) -> None:
        forged = dataclasses.replace(self.capability, capability_id="cap_" + "e" * 32)
        envelope = make_envelope(
            forged,
            origin=self.provider.origin,
            method="POST",
            path="/v1/chat/completions",
            headers={"content-type": "application/json"},
            body=DEFAULT_BODY,
        )
        status, body = self.post(envelope)
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_UNKNOWN.value)

    def test_budget_is_enforced_end_to_end(self) -> None:
        for _ in range(self.policy.max_requests_per_capability):
            status, _body = self.post_request()
            self.assertEqual(status, 200)
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_BUDGET_EXHAUSTED.value)
        self.assertEqual(len(self.provider.requests()), self.policy.max_requests_per_capability)

    def test_concurrent_requests_never_exceed_the_budget(self) -> None:
        def call(_: int) -> int:
            status, body = self.post_request()
            if status == 200:
                return 0
            self.assertEqual(body["reason"], BrokerReason.CAPABILITY_BUDGET_EXHAUSTED.value)
            return 1

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(call, range(12)))
        self.assertEqual(results.count(0), self.policy.max_requests_per_capability)
        self.assertEqual(len(self.provider.requests()), self.policy.max_requests_per_capability)

    def test_adapter_cannot_supply_its_own_clock(self) -> None:
        envelope = self.envelope()
        envelope["now"] = EPOCH
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_unknown_envelope_field_refused(self) -> None:
        envelope = self.envelope()
        envelope["url"] = "https://evil.invalid"
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_unknown_request_field_refused(self) -> None:
        envelope = self.envelope()
        request = dict(envelope["request"])  # type: ignore[arg-type]
        request["url"] = "https://evil.invalid"
        envelope["request"] = request
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_duplicate_envelope_member_refused(self) -> None:
        raw = json.dumps(self.envelope()).replace('"request":', '"request":{},"request":', 1)
        status, body = post_raw(
            self.server.url, raw.encode("utf-8"), expected_port=self.server.port
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_malformed_base64_refused(self) -> None:
        envelope = self.envelope()
        request = dict(envelope["request"])  # type: ignore[arg-type]
        request["body_b64"] = "not base64!"
        envelope["request"] = request
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_non_json_envelope_refused(self) -> None:
        status, body = post_raw(
            self.server.url, b"not-json", expected_port=self.server.port
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)
        self.assertEqual(self.provider.requests(), ())

    def test_get_on_broker_endpoint_refused(self) -> None:
        import urllib.error

        from tests.a04.support import _loopback_opener, _loopback_url

        _loopback_url(self.server.url, self.server.port)
        import urllib.request

        request = urllib.request.Request(self.server.url, method="GET")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            _loopback_opener().open(request, timeout=10)
        self.assertEqual(caught.exception.code, 405)

    def test_unknown_broker_path_refused(self) -> None:
        import urllib.error
        import urllib.request

        from tests.a04.support import _loopback_opener, _loopback_url

        url = self.server.url.replace("/broker/request", "/broker/other")
        _loopback_url(url, self.server.port)
        request = urllib.request.Request(
            url, data=b"{}", method="POST", headers={"Content-Type": "application/json"}
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            _loopback_opener().open(request, timeout=10)
        self.assertEqual(caught.exception.code, 404)

    def test_proxy_is_not_a_general_relay(self) -> None:
        status, _body = self.post_request(origin="https://other-provider.invalid")
        self.assertEqual(status, 403)
        status, body = self.post({"capability": {}, "request": {}})
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)
        self.assertEqual(self.provider.requests(), ())

    def test_test_http_client_rejects_non_loopback_targets(self) -> None:
        with self.assertRaises(AssertionError):
            post_json("http://10.0.0.1:80/x", {}, expected_port=80)
        with self.assertRaises(AssertionError):
            post_json(self.server.url, {}, expected_port=self.server.port + 1)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
