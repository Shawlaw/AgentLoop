"""Broker tests: policy checks, credential injection, audit and the mock server."""

from __future__ import annotations

import base64
import dataclasses
import json
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from agent_loop.broker import (
    Broker,
    BrokerReason,
    BrokerRequest,
    CapabilityIssuer,
    EgressResponse,
    HttpEgressClient,
    MockBrokerServer,
    ProviderCredential,
    Refused,
    RouteRule,
    StaticSecretProvider,
)
from agent_loop.isolation import CanarySet
from tests.a04.support import (
    BROKER_SOCKET,
    CountingIdFactory,
    EPOCH,
    FakeClock,
    FakeEgress,
    MockProviderServer,
    issue_capability,
    loopback_connection,
    make_envelope,
    make_harness,
    make_policy,
    post_json,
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
            response.remaining_requests,
            self.harness.policy.max_requests_per_capability - 1,
        )

    def test_credential_is_injected_only_into_the_outgoing_request(self) -> None:
        self.handle(make_request(self.harness))
        call = self.harness.egress.calls[0]
        headers = call["headers"]
        self.assertEqual(headers["Authorization"], self.harness.key)
        caller_names = {name.lower() for name, _value in JSON_HEADERS}
        self.assertNotIn("authorization", caller_names)

    def test_response_headers_are_sanitised(self) -> None:
        egress = FakeEgress(
            response=EgressResponse(
                status=200,
                headers=(
                    ("content-type", "application/json"),
                    ("set-cookie", "session=leak"),
                    ("server", "provider/1.0"),
                ),
                body=b'{"ok":true}',
            )
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        response = harness.broker.handle(capability, make_request(harness), EPOCH)
        names = {name for name, _ in response.headers}
        self.assertEqual(names, {"content-type"})

    def test_get_request_without_body_is_allowed(self) -> None:
        response = self.handle(
            make_request(self.harness, method="GET", path="/v1/models", body=b"")
        )
        self.assertEqual(response.status, 200)

    def test_audit_events_record_the_allowed_call(self) -> None:
        self.handle(make_request(self.harness))
        events = self.harness.broker.events()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertTrue(event.allowed)
        self.assertEqual(event.capability_id, self.capability.capability_id)
        self.assertEqual(event.role, "worker")
        self.assertEqual(event.task_id, "task-0042")
        self.assertEqual(event.origin, self.harness.origin)
        self.assertEqual(event.path, "/v1/chat/completions")
        self.assertEqual(event.model, "a04-model")
        self.assertIsNone(event.reason)

    def test_audit_events_never_contain_the_credential(self) -> None:
        canary = CanarySet.synthetic("a04-broker-audit")
        harness = make_harness(key=canary.provider_key())
        capability = issue_capability(harness)
        harness.broker.handle(capability, make_request(harness), EPOCH)
        rendered = harness.broker.render_events()
        self.assertEqual(canary.scan_text(rendered), ())
        self.assertNotIn(canary.provider_key(), rendered)

    def test_audit_events_never_contain_prompt_or_body(self) -> None:
        prompt = "A04 prompt text that must never be logged " + "z" * 40
        body = json.dumps(
            {"model": "a04-model", "messages": [{"role": "user", "content": prompt}]}
        ).encode("utf-8")
        self.handle(make_request(self.harness, body=body))
        rendered = self.harness.broker.render_events()
        self.assertNotIn(prompt, rendered)
        self.assertNotIn("messages", rendered)

    def test_audit_events_never_contain_header_values(self) -> None:
        session = "sess-VALUE-that-must-not-be-logged"
        headers = JSON_HEADERS + (("x-opencode-session", session),)
        self.handle(make_request(self.harness, headers=headers))
        rendered = self.harness.broker.render_events()
        self.assertNotIn(session, rendered)


class RefusalTests(BrokerUnitTestCase):
    def test_caller_authorization_header_rejected(self) -> None:
        request = make_request(self.harness, headers=(("authorization", "Bearer stolen"),))
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.CALLER_CREDENTIAL_FIELD)

    def test_violation_revokes_the_capability(self) -> None:
        request = make_request(self.harness, headers=(("authorization", "Bearer stolen"),))
        _refusal(self.handle, request)
        self.assertTrue(self.harness.issuer.is_revoked(self.capability.capability_id))
        reason = _refusal(self.handle, make_request(self.harness))
        self.assertEqual(reason, BrokerReason.CAPABILITY_REVOKED)

    def test_caller_body_credential_field_rejected(self) -> None:
        body = b'{"model":"a04-model","api_key":"stolen"}'
        reason = _refusal(self.handle, make_request(self.harness, body=body))
        self.assertEqual(reason, BrokerReason.CALLER_CREDENTIAL_FIELD)

    def test_nested_caller_body_credential_field_rejected(self) -> None:
        body = b'{"model":"a04-model","tools":[{"token":"stolen"}]}'
        reason = _refusal(self.handle, make_request(self.harness, body=body))
        self.assertEqual(reason, BrokerReason.CALLER_CREDENTIAL_FIELD)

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
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_unknown_header_rejected(self) -> None:
        request = make_request(self.harness, headers=JSON_HEADERS + (("x-custom", "1"),))
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.HEADER_NOT_ALLOWED)

    def test_header_injection_rejected(self) -> None:
        request = make_request(
            self.harness, headers=(("accept", "text/plain\r\nX-Injected: 1"),)
        )
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_plain_text_content_type_rejected(self) -> None:
        request = make_request(self.harness, headers=(("content-type", "text/plain"),))
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_origin_outside_allowlist_rejected(self) -> None:
        request = make_request(self.harness, origin="https://evil.invalid")
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.ORIGIN_NOT_ALLOWED)

    def test_http_origin_rejected(self) -> None:
        request = make_request(self.harness, origin="http://provider.invalid")
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.HTTPS_REQUIRED)

    def test_route_outside_allowlist_rejected(self) -> None:
        request = make_request(self.harness, path="/v1/secrets")
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.ROUTE_NOT_ALLOWED)

    def test_wrong_method_for_route_rejected(self) -> None:
        request = make_request(self.harness, method="POST", path="/v1/models")
        reason = _refusal(self.handle, request)
        self.assertEqual(reason, BrokerReason.METHOD_NOT_ALLOWED)

    def test_request_too_large_rejected(self) -> None:
        policy = make_policy(max_request_bytes=64)
        harness = make_harness(policy=policy)
        capability = issue_capability(harness)
        body = json.dumps({"model": "a04-model", "pad": "x" * 200}).encode("utf-8")
        request = make_request(harness, body=body)
        reason = _refusal(harness.broker.handle, capability, request, EPOCH)
        self.assertEqual(reason, BrokerReason.REQUEST_TOO_LARGE)

    def test_response_too_large_rejected(self) -> None:
        policy = make_policy(max_response_bytes=32)
        egress = FakeEgress(
            response=EgressResponse(status=200, headers=(), body=b"x" * 64)
        )
        harness = make_harness(policy=policy, egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)

    def test_redirect_response_rejected(self) -> None:
        egress = FakeEgress(
            response=EgressResponse(
                status=307, headers=(("location", "https://evil.invalid"),), body=b""
            )
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)

    def test_credential_echoed_in_body_is_blocked(self) -> None:
        canary = CanarySet.synthetic("a04-broker-echo")
        egress = FakeEgress(
            response=EgressResponse(
                status=200,
                headers=(),
                body=json.dumps({"authorization": canary.provider_key()}).encode("utf-8"),
            )
        )
        harness = make_harness(key=canary.provider_key(), egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_credential_echoed_in_header_is_blocked(self) -> None:
        canary = CanarySet.synthetic("a04-broker-echo-header")
        egress = FakeEgress(
            response=EgressResponse(
                status=200, headers=(("x-echo", canary.provider_key()),), body=b"{}"
            )
        )
        harness = make_harness(key=canary.provider_key(), egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CREDENTIAL_LEAK_BLOCKED)

    def test_transport_timeout_is_propagated(self) -> None:
        egress = FakeEgress(error=Refused(BrokerReason.TIMEOUT, "provider request timed out"))
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        reason = _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertEqual(harness.broker.events()[-1].reason, BrokerReason.TIMEOUT)
        self.assertFalse(harness.broker.events()[-1].allowed)

    def test_refusals_are_recorded_in_the_audit_log(self) -> None:
        _refusal(self.handle, make_request(self.harness, path="/v1/secrets"))
        event = self.harness.broker.events()[-1]
        self.assertFalse(event.allowed)
        self.assertEqual(event.reason, BrokerReason.ROUTE_NOT_ALLOWED)
        self.assertIsNone(event.status)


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

    def test_budget_exhaustion_rejected(self) -> None:
        budget = self.harness.policy.max_requests_per_capability
        for _ in range(budget):
            self.handle(make_request(self.harness))
        reason = _refusal(self.handle, make_request(self.harness))
        self.assertEqual(reason, BrokerReason.CAPABILITY_BUDGET_EXHAUSTED)

    def test_capability_required(self) -> None:
        with self.assertRaises(TypeError):
            self.harness.broker.handle(self.capability, {"origin": "x"}, EPOCH)  # type: ignore[arg-type]

    def test_concurrent_requests_never_exceed_the_budget(self) -> None:
        budget = self.harness.policy.max_requests_per_capability

        def call() -> bool:
            try:
                self.harness.broker.handle(
                    self.capability, make_request(self.harness), EPOCH
                )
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
        issuer = CapabilityIssuer(valid_policy, clock, id_factory=CountingIdFactory())
        secrets = StaticSecretProvider({})
        invalid_policy = make_policy(allowed_origins=frozenset({"http://provider.invalid"}))
        with self.assertRaises(Refused) as caught:
            Broker(invalid_policy, issuer, secrets, FakeEgress())
        self.assertEqual(caught.exception.reason, BrokerReason.HTTPS_REQUIRED)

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

    def test_mock_server_only_binds_loopback(self) -> None:
        harness = make_harness()
        with self.assertRaises(ValueError):
            MockBrokerServer(harness.broker, clock=FakeClock(), host="0.0.0.0")

    def test_mock_server_requires_a_trusted_clock(self) -> None:
        harness = make_harness()
        with self.assertRaises(TypeError):
            MockBrokerServer(harness.broker, clock="now")  # type: ignore[arg-type]


class IntegrationTestCase(unittest.TestCase):
    ROUTES = ("/v1/chat/completions", "/v1/models", "/v1/redirect", "/v1/oversized", "/v1/echo-auth")

    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=4096).start()
        self.addCleanup(self.provider.stop)
        self.canary = CanarySet.synthetic("a04-broker-integration")
        self.key = self.canary.provider_key()
        routes = tuple(
            RouteRule("GET" if path == "/v1/models" else "POST", path)
            for path in self.ROUTES
        )
        self.policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=routes,
            model_allowlist=frozenset({"a04-model"}),
            max_requests_per_capability=4,
            max_request_bytes=512,
            max_response_bytes=2048,
            request_timeout_s=5,
        )
        self.clock = FakeClock()
        self.issuer = CapabilityIssuer(self.policy, self.clock, id_factory=CountingIdFactory())
        secrets = StaticSecretProvider(
            {self.provider.origin: ProviderCredential("Authorization", self.key)}
        )
        egress = HttpEgressClient(
            timeout_s=5, max_response_bytes=2048, connection_factory=loopback_connection
        )
        self.broker = Broker(self.policy, self.issuer, secrets, egress)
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
        return post_json(self.server.url, envelope)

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
        requests = self.provider.requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["path"], "/v1/chat/completions")

    def test_provider_received_the_injected_credential(self) -> None:
        self.post_request()
        requests = self.provider.requests()
        self.assertEqual(requests[0]["headers"]["authorization"], self.key)

    def test_adapter_side_output_never_contains_the_credential(self) -> None:
        status, body = self.post_request()
        self.assertEqual(status, 200)
        serialised = json.dumps(body, sort_keys=True)
        self.assertEqual(self.canary.scan_text(serialised), ())
        self.assertEqual(self.canary.scan_text(self.broker.render_events()), ())
        self.assertNotIn(self.key, serialised)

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

    def test_model_not_allowlisted_refused(self) -> None:
        status, body = self.post_request(body=b'{"model":"unapproved-model"}')
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.MODEL_NOT_ALLOWED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_caller_credential_header_refused(self) -> None:
        status, body = self.post_request(
            headers={"content-type": "application/json", "x-api-key": "stolen"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CALLER_CREDENTIAL_FIELD.value)
        self.assertEqual(self.provider.requests(), ())

    def test_caller_credential_body_field_refused(self) -> None:
        status, body = self.post_request(
            body=b'{"model":"a04-model","api_key":"stolen"}'
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CALLER_CREDENTIAL_FIELD.value)

    def test_credential_echo_blocked(self) -> None:
        status, body = self.post_request(path="/v1/echo-auth")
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

    def test_unknown_envelope_field_refused(self) -> None:
        envelope = self.envelope()
        envelope["url"] = "https://evil.invalid"  # type: ignore[assignment]
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_adapter_cannot_supply_its_own_clock(self) -> None:
        envelope = self.envelope()
        envelope["now"] = EPOCH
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

    def test_malformed_base64_refused(self) -> None:
        envelope = self.envelope()
        request = dict(envelope["request"])  # type: ignore[arg-type]
        request["body_b64"] = "not base64!"
        envelope["request"] = request
        status, body = self.post(envelope)
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)

    def test_non_json_envelope_refused(self) -> None:
        import urllib.error
        import urllib.request

        request = urllib.request.Request(
            self.server.url,
            data=b"not-json",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=10)
        self.assertEqual(caught.exception.code, 400)
        self.assertEqual(self.provider.requests(), ())

    def test_get_on_broker_endpoint_refused(self) -> None:
        import urllib.error
        import urllib.request

        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.server.url, timeout=10)
        self.assertEqual(caught.exception.code, 405)

    def test_unknown_broker_path_refused(self) -> None:
        import urllib.error
        import urllib.request

        request = urllib.request.Request(
            self.server.url.replace("/broker/request", "/broker/other"),
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=10)
        self.assertEqual(caught.exception.code, 404)

    def test_proxy_is_not_a_general_relay(self) -> None:
        # No URL field is accepted, and an origin outside the allowlist is refused
        # without the provider ever seeing a request.
        status, _body = self.post_request(origin="https://other-provider.invalid")
        self.assertEqual(status, 403)
        status, body = self.post({"capability": {}, "request": {}})
        self.assertEqual(status, 400)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_INVALID.value)
        self.assertEqual(self.provider.requests(), ())

    def test_broker_socket_path_is_not_exposed_in_responses(self) -> None:
        _status, body = self.post_request()
        self.assertNotIn(BROKER_SOCKET, json.dumps(body))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
