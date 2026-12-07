"""Broker tests: audit integrity, strict framing, credentials, mock server."""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from agent_loop.broker import (
    Broker,
    BrokerReason,
    BrokerRequest,
    CapabilityIssuer,
    EgressConfig,
    EgressResponse,
    HttpEgressClient,
    InboundProtocolError,
    InboundTimeout,
    LoopbackMockTransport,
    MockBrokerServer,
    ProviderCredential,
    Refused,
    RouteRule,
    StaticSecretProvider,
    TransportAttestation,
    read_bounded_body,
)
import agent_loop.broker.server as server_module
from agent_loop.isolation import CanarySet
from tests.a04.support import (
    BROKER_SOCKET,
    BlockingClock,
    CountingCorrelationFactory,
    CountingIdFactory,
    EPOCH,
    FakeClock,
    FakeEgress,
    MockProviderServer,
    SECRET,
    capability_payload,
    issue_capability,
    make_envelope,
    make_egress_response,
    make_harness,
    make_policy,
    post_json,
    post_raw,
    raw_http_exchange,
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
        self.assertEqual(call["headers"]["authorization"], "Bearer " + self.harness.key)

    def test_outgoing_body_is_the_canonical_json_representation(self) -> None:
        body = b'{"messages": [], "model": "a04-model"}'
        self.handle(make_request(self.harness, body=body))
        self.assertEqual(self.harness.egress.calls[0]["body"], b'{"messages":[],"model":"a04-model"}')

    def test_response_headers_are_sanitised(self) -> None:
        egress = FakeEgress(
            self.harness.policy,
            response=make_egress_response(
                headers=(("set-cookie", "session=leak"), ("server", "provider/1.0"))
            ),
        )
        harness = make_harness(egress=egress)
        capability = issue_capability(harness)
        response = harness.broker.handle(capability, make_request(harness), EPOCH)
        self.assertEqual({name for name, _ in response.headers}, {"content-type"})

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

    def test_audit_is_bounded(self) -> None:
        harness = make_harness(max_events=2)
        capability = issue_capability(harness)
        for _ in range(3):
            harness.broker.handle(capability, make_request(harness), EPOCH)
        events = harness.broker.events()
        self.assertEqual(len(events), 2)
        self.assertEqual([event.sequence for event in events], [2, 3])


class AuditIntegrityTests(BrokerUnitTestCase):
    """Caller-supplied fields never reach the audit log, including refusals."""

    def test_tampered_registered_claim_audits_registry_metadata_only(self) -> None:
        tampered = dataclasses.replace(
            self.capability,
            role="reviewer",
            task_id="attacker-task",
            session_id="attacker-session",
            revision="attacker-revision",
        )
        reason = _refusal(self.harness.broker.handle, tampered, make_request(self.harness), EPOCH)
        self.assertEqual(reason, BrokerReason.CAPABILITY_MISMATCH)
        rendered = self.harness.broker.render_events()
        for attacker_value in (
            "attacker-task",
            "attacker-session",
            "attacker-revision",
            self.capability.capability_id,
        ):
            self.assertNotIn(attacker_value, rendered)
        parsed = json.loads(rendered)[-1]
        self.assertFalse(parsed["allowed"])
        self.assertEqual(parsed["reason"], "CAPABILITY_MISMATCH")
        self.assertEqual(parsed["task_id"], "task-0042")
        self.assertEqual(parsed["session_id"], "session-7")
        self.assertEqual(parsed["revision"], "rev-1")
        self.assertEqual(parsed["role"], "worker")
        self.assertIsNone(parsed["route_id"])
        self.assertIsNone(parsed["origin"])

    def test_unknown_capability_refusal_has_no_metadata(self) -> None:
        forged = dataclasses.replace(
            self.capability, capability_id="cap_" + "f" * 32, task_id="attacker-task"
        )
        _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH)
        parsed = json.loads(self.harness.broker.render_events())[-1]
        self.assertEqual(parsed["correlation_id"], "")
        self.assertEqual(parsed["role"], "")
        self.assertEqual(parsed["task_id"], "")
        self.assertNotIn("attacker-task", self.harness.broker.render_events())

    def test_refusal_omits_raw_caller_fields(self) -> None:
        poison = "A04CANARYpoison-" + "q" * 40
        request = make_request(
            self.harness,
            origin="https://evil.invalid/" + poison,
            path="/v1/" + poison,
            headers=(("accept", poison),),
        )
        _refusal(self.handle, request)
        rendered = self.harness.broker.render_events()
        self.assertNotIn(poison, rendered)
        parsed = json.loads(rendered)[-1]
        self.assertIsNone(parsed["route_id"])
        self.assertIsNone(parsed["origin"])

    def test_tampered_claim_is_rejected_before_registry_metadata_leaks(self) -> None:
        # The claim's id is real, but every other field is attacker-chosen.
        tampered = dataclasses.replace(self.capability, expires_at=EPOCH + 99999)
        self.assertEqual(
            _refusal(self.harness.broker.handle, tampered, make_request(self.harness), EPOCH),
            BrokerReason.CAPABILITY_MISMATCH,
        )
        rendered = self.harness.broker.render_events()
        self.assertNotIn(str(EPOCH + 99999), rendered)
        self.assertNotIn(self.capability.capability_id, rendered)


class StrictJsonTests(BrokerUnitTestCase):
    def test_duplicate_request_member_rejected(self) -> None:
        body = b'{"model":"a04-model","model":"unapproved-model"}'
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness, body=body)),
            BrokerReason.REQUEST_INVALID,
        )
        self.assertFalse(self.harness.egress.calls)

    def test_non_finite_request_number_rejected(self) -> None:
        for literal in (b"NaN", b"Infinity", b"-Infinity", b"1e400"):
            with self.subTest(literal=literal):
                body = b'{"model":"a04-model","temperature":' + literal + b"}"
                self.assertEqual(
                    _refusal(self.handle, make_request(self.harness, body=body)),
                    BrokerReason.REQUEST_INVALID,
                )

    def test_deeply_nested_request_rejected_without_crashing(self) -> None:
        body = b'{"model":"a04-model","x":' + b"[" * 400 + b"]" * 400 + b"}"
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness, body=body)),
            BrokerReason.REQUEST_INVALID,
        )

    def test_duplicate_response_member_rejected(self) -> None:
        harness = make_harness(
            response=make_egress_response(body=b'{"ok":true,"ok":false}')
        )
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.RESPONSE_INVALID,
        )

    def test_non_finite_response_number_rejected(self) -> None:
        harness = make_harness(response=make_egress_response(body=b'{"score":NaN}'))
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.RESPONSE_INVALID,
        )

    def test_non_json_response_rejected(self) -> None:
        harness = make_harness(
            response=make_egress_response(body=b"not-json", content_type="text/plain")
        )
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.RESPONSE_INVALID,
        )


class HeaderTests(BrokerUnitTestCase):
    def test_caller_authorization_header_rejected(self) -> None:
        request = make_request(self.harness, headers=(("authorization", "Bearer stolen"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.CALLER_CREDENTIAL_FIELD)

    def test_uppercase_header_name_rejected(self) -> None:
        request = make_request(self.harness, headers=(("Accept", "application/json"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_INVALID)

    def test_unknown_header_rejected(self) -> None:
        request = make_request(self.harness, headers=JSON_HEADERS + (("x-custom", "1"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_NOT_ALLOWED)

    def test_header_ceilings_enforced(self) -> None:
        for label, headers in (
            ("too_many", tuple(("accept", "x") for _ in range(20))),
            ("too_long", (("accept", "a" * 5000),)),
        ):
            with self.subTest(case=label):
                harness = make_harness()
                capability = issue_capability(harness)
                request = make_request(harness, headers=headers)
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, request, EPOCH),
                    BrokerReason.HEADER_TOO_LARGE,
                )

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

    def test_non_ascii_header_value_rejected(self) -> None:
        request = make_request(self.harness, headers=(("accept", "text/plain é"),))
        self.assertEqual(_refusal(self.handle, request), BrokerReason.HEADER_INVALID)


class RefusalTests(BrokerUnitTestCase):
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
        reason = _refusal(
            self.handle, make_request(self.harness, body=b'{"model":"unapproved-model"}')
        )
        self.assertEqual(reason, BrokerReason.MODEL_NOT_ALLOWED)
        self.assertFalse(self.harness.egress.calls)

    def test_get_with_body_rejected(self) -> None:
        request = make_request(self.harness, method="GET", path="/v1/models", body=DEFAULT_BODY)
        self.assertEqual(_refusal(self.handle, request), BrokerReason.REQUEST_INVALID)

    def test_origin_route_method_refused(self) -> None:
        cases = {
            BrokerReason.ORIGIN_NOT_ALLOWED: ("https://evil.invalid", "POST", "/v1/chat/completions"),
            BrokerReason.HTTPS_REQUIRED: ("http://provider.invalid", "POST", "/v1/chat/completions"),
            BrokerReason.ROUTE_NOT_ALLOWED: ("https://provider.invalid", "POST", "/v1/secrets"),
            BrokerReason.METHOD_NOT_ALLOWED: ("https://provider.invalid", "POST", "/v1/models"),
        }
        for expected, (origin, method, path) in cases.items():
            with self.subTest(reason=expected):
                harness = make_harness()
                capability = issue_capability(harness)
                request = make_request(harness, origin=origin, method=method, path=path)
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, request, EPOCH), expected
                )

    def test_request_too_large_rejected_and_revoked(self) -> None:
        policy = make_policy(max_request_bytes=64)
        harness = make_harness(policy=policy)
        capability = issue_capability(harness)
        body = json.dumps({"model": "a04-model", "pad": "x" * 200}).encode("utf-8")
        request = make_request(harness, body=body)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, request, EPOCH),
            BrokerReason.REQUEST_TOO_LARGE,
        )
        self.assertTrue(harness.issuer.is_revoked(capability.capability_id))
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CAPABILITY_REVOKED,
        )
        self.assertFalse(harness.egress.calls)

    def test_response_too_large_rejected(self) -> None:
        policy = make_policy(max_response_bytes=32)
        harness = make_harness(
            policy=policy, response=EgressResponse(status=200, headers=(), body=b"x" * 64)
        )
        capability = issue_capability(harness)
        # The injected response has no framing headers: refused either way.
        self.assertIn(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            {BrokerReason.RESPONSE_TOO_LARGE, BrokerReason.RESPONSE_INVALID},
        )

    def test_whole_redirect_class_rejected(self) -> None:
        for status in (300, 304, 307, 399):
            with self.subTest(status=status):
                harness = make_harness(
                    response=make_egress_response(
                        body=b"{}", status=status, headers=(("location", "https://evil.invalid"),)
                    )
                )
                capability = issue_capability(harness)
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
                    BrokerReason.REDIRECT_NOT_ALLOWED,
                )


class BrokerFramingBoundaryTests(BrokerUnitTestCase):
    """The broker compares the declared length with the bytes it received."""

    def _reason_for(self, body: bytes, declared: int) -> BrokerReason:
        response = make_egress_response(
            body=body, headers=(("content-length", str(declared)),)
        )
        harness = make_harness(response=response)
        capability = issue_capability(harness)
        return _refusal(harness.broker.handle, capability, make_request(harness), EPOCH)

    def test_declared_length_shorter_than_body_refused(self) -> None:
        body = b'{"ok":true}'
        self.assertEqual(
            self._reason_for(body, len(body) - 1), BrokerReason.RESPONSE_INVALID
        )

    def test_declared_length_longer_than_body_refused(self) -> None:
        body = b'{"ok":true}'
        self.assertEqual(
            self._reason_for(body, len(body) + 1), BrokerReason.RESPONSE_INVALID
        )

    def test_declared_length_equal_to_body_accepted(self) -> None:
        body = b'{"ok":true}'
        harness = make_harness(
            response=make_egress_response(
                body=body, headers=(("content-length", str(len(body))),)
            )
        )
        capability = issue_capability(harness)
        response = harness.broker.handle(capability, make_request(harness), EPOCH)
        self.assertEqual(response.body, body)


class CredentialLeakTests(BrokerUnitTestCase):
    def test_raw_key_echo_blocked(self) -> None:
        harness = make_harness(
            response=make_egress_response(body=json.dumps({"t": self.harness.key}).encode())
        )
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CREDENTIAL_LEAK_BLOCKED,
        )

    def test_scheme_prefixed_echo_blocked(self) -> None:
        harness = make_harness(
            response=make_egress_response(
                body=json.dumps({"authorization": "Bearer " + self.harness.key}).encode()
            )
        )
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CREDENTIAL_LEAK_BLOCKED,
        )

    def test_escaped_and_nested_echo_blocked(self) -> None:
        key = self.harness.key
        escaped = ('{"nested":{"list":["prefix","\\u0041' + key[1:] + '"]}}').encode("utf-8")
        self.assertNotIn(key.encode("utf-8"), escaped)
        harness = make_harness(response=make_egress_response(body=escaped))
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CREDENTIAL_LEAK_BLOCKED,
        )

    def test_header_echo_blocked(self) -> None:
        harness = make_harness(
            response=make_egress_response(headers=(("x-echo", self.harness.key),))
        )
        capability = issue_capability(harness)
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CREDENTIAL_LEAK_BLOCKED,
        )

    def test_credential_with_edge_whitespace_is_refused_at_construction(self) -> None:
        for secret in (SECRET + " ", " " + SECRET):
            with self.subTest(secret=repr(secret[:6])):
                with self.assertRaises(ValueError):
                    ProviderCredential("Authorization", secret)
        with self.assertRaises(ValueError):
            ProviderCredential("Authorization", SECRET, scheme="Bearer ")

    def test_credential_header_name_cannot_be_transport_owned(self) -> None:
        for name in ("Host", "Content-Length", "Transfer-Encoding", "Connection"):
            with self.subTest(name=name):
                with self.assertRaises(Refused) as caught:
                    ProviderCredential(name, SECRET)
                self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_credential_repr_is_redacted(self) -> None:
        credential = ProviderCredential("Authorization", SECRET)
        self.assertNotIn(SECRET, repr(credential))
        self.assertIn("redacted", repr(credential))


class RevocationTests(BrokerUnitTestCase):
    def _violating_requests(self) -> dict[str, BrokerRequest]:
        return {
            "origin": make_request(self.harness, origin="https://evil.invalid"),
            "https": make_request(self.harness, origin="http://provider.invalid"),
            "route": make_request(self.harness, path="/v1/secrets"),
            "path": make_request(self.harness, path="/v1/%2e%2e/secrets"),
            "method": make_request(self.harness, method="POST", path="/v1/models"),
            "model": make_request(self.harness, body=b'{"model":"unapproved-model"}'),
            "header": make_request(self.harness, headers=JSON_HEADERS + (("x-custom", "1"),)),
            "credential_header": make_request(
                self.harness, headers=(("authorization", "Bearer stolen"),)
            ),
            "credential_body": make_request(
                self.harness, body=b'{"model":"a04-model","api_key":"stolen"}'
            ),
            "request_too_large": make_request(
                self.harness,
                body=json.dumps({"model": "a04-model", "pad": "x" * 5000}).encode(),
            ),
        }

    def test_every_violation_revokes_the_capability(self) -> None:
        for label, request in self._violating_requests().items():
            with self.subTest(violation=label):
                harness = make_harness()
                capability = issue_capability(harness)
                _refusal(harness.broker.handle, capability, request, EPOCH)
                self.assertTrue(harness.issuer.is_revoked(capability.capability_id))
                self.assertEqual(
                    _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
                    BrokerReason.CAPABILITY_REVOKED,
                )
                self.assertFalse(harness.egress.calls)

    def test_revocation_cannot_be_disabled(self) -> None:
        with self.assertRaises(TypeError):
            Broker(
                self.harness.policy,
                self.harness.issuer,
                StaticSecretProvider({}),
                self.harness.egress,
                clock=self.harness.clock,
                allow_mock_egress=True,
                revoke_on_violation=False,  # type: ignore[call-arg]
            )


class CapabilityRefusalTests(BrokerUnitTestCase):
    def test_expired_capability_rejected(self) -> None:
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness), EPOCH + 61),
            BrokerReason.CAPABILITY_EXPIRED,
        )

    def test_revoked_and_unknown_capability_rejected(self) -> None:
        self.harness.issuer.revoke(self.capability.capability_id)
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness)), BrokerReason.CAPABILITY_REVOKED
        )
        forged = dataclasses.replace(self.capability, capability_id="cap_" + "f" * 32)
        self.assertEqual(
            _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH),
            BrokerReason.CAPABILITY_UNKNOWN,
        )

    def test_malformed_claim_rejected_with_stable_reason(self) -> None:
        forged = dataclasses.replace(self.capability, capability_id=["x"])  # type: ignore[arg-type]
        self.assertEqual(
            _refusal(self.harness.broker.handle, forged, make_request(self.harness), EPOCH),
            BrokerReason.CAPABILITY_INVALID,
        )

    def test_budget_exhaustion_rejected(self) -> None:
        budget = self.harness.policy.max_requests_per_capability
        for _ in range(budget):
            self.handle(make_request(self.harness))
        self.assertEqual(
            _refusal(self.handle, make_request(self.harness)),
            BrokerReason.CAPABILITY_BUDGET_EXHAUSTED,
        )

    def test_expiry_during_processing_blocks_before_egress(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        harness.clock.advance_on_call(2, 61)  # first call: issuance, second: budget spend
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.CAPABILITY_EXPIRED,
        )
        self.assertFalse(harness.egress.calls)
        self.assertEqual(
            harness.issuer.remaining_requests(capability.capability_id),
            harness.policy.max_requests_per_capability,
        )

    def test_clock_is_sampled_inside_the_budget_lock(self) -> None:
        issuer_clock = FakeClock()
        blocking = BlockingClock()
        harness = make_harness(clock=issuer_clock, broker_clock=blocking)
        capability = issue_capability(harness)
        outcome: dict[str, object] = {}

        def spend() -> None:
            try:
                harness.broker.handle(capability, make_request(harness), EPOCH)
                outcome["ok"] = True
            except Refused as exc:
                outcome["reason"] = exc.reason

        worker = threading.Thread(target=spend)
        worker.start()
        self.assertTrue(blocking.wait_until_called(5), "budget spend never reached the clock")
        blocking.advance_and_release(61)  # capability expires while the spend waits
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcome.get("reason"), BrokerReason.CAPABILITY_EXPIRED)
        self.assertFalse(harness.egress.calls)
        self.assertEqual(
            harness.issuer.remaining_requests(capability.capability_id),
            harness.policy.max_requests_per_capability,
        )

    def test_trusted_time_is_sampled_after_acquiring_the_budget_lock(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        issuer = harness.issuer
        lock = issuer._lock
        attempting = threading.Event()
        sampled = threading.Event()

        class _ObservedLock:
            def __enter__(self) -> None:
                attempting.set()
                lock.acquire()

            def __exit__(self, *exc: object) -> None:
                lock.release()

        def sample() -> int:
            sampled.set()
            return harness.clock()

        with mock.patch.object(issuer, "_lock", _ObservedLock()):
            with ThreadPoolExecutor(max_workers=1) as pool:
                with lock:
                    spend = pool.submit(_refusal, issuer.consume, capability, EPOCH, sample)
                    self.assertTrue(attempting.wait(5), "consume never attempted the budget lock")
                    self.assertFalse(sampled.is_set(), "clock sampled before the lock was acquired")
                    self.assertFalse(spend.done())
                    harness.clock.advance(61)
                self.assertEqual(spend.result(timeout=5), BrokerReason.CAPABILITY_EXPIRED)

        self.assertTrue(sampled.is_set())
        self.assertEqual(issuer.remaining_requests(capability.capability_id), capability.request_budget)

    def test_broken_trusted_clock_rejected(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        harness.clock.now = "later"  # type: ignore[assignment]
        self.assertEqual(
            _refusal(harness.broker.handle, capability, make_request(harness), EPOCH),
            BrokerReason.POLICY_INVALID,
        )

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


class InboundReadTests(unittest.TestCase):
    """Absolute inbound deadline and framing of the bounded body reader."""

    def test_complete_read_within_deadline(self) -> None:
        clock = _StepClock(step=0.0)
        payload = b"x" * 100
        result = read_bounded_body(
            length=100,
            read_once=lambda n: payload[:n],
            set_timeout=lambda seconds: None,
            monotonic=clock,
            timeout_s=5,
            chunk=64,
        )
        self.assertEqual(result, payload)

    def test_partial_progress_beyond_deadline_refused(self) -> None:
        clock = _StepClock(step=0.0)
        reads: list[int] = []

        def read_once(n: int) -> bytes:
            reads.append(n)
            clock.advance(3.0)  # each read makes progress but also consumes time
            return b"x" * n

        with self.assertRaises(InboundTimeout):
            read_bounded_body(
                length=1000,
                read_once=read_once,
                set_timeout=lambda seconds: None,
                monotonic=clock,
                timeout_s=5,
                chunk=64,
            )
        # The callback must actually run; a clock that trips before the first
        # read would otherwise pass this test without testing progress.
        self.assertTrue(reads)

    def test_single_slow_read_beyond_deadline_refused(self) -> None:
        clock = _StepClock(step=0.0)
        reads: list[int] = []

        def read_once(n: int) -> bytes:
            reads.append(n)
            clock.advance(10.0)
            return b"x" * n

        with self.assertRaises(InboundTimeout):
            read_bounded_body(
                length=10,
                read_once=read_once,
                set_timeout=lambda seconds: None,
                monotonic=clock,
                timeout_s=5,
            )
        self.assertEqual(len(reads), 1)

    def test_premature_eof_refused(self) -> None:
        clock = _StepClock(step=0.0)
        with self.assertRaises(InboundProtocolError):
            read_bounded_body(
                length=10,
                read_once=lambda n: b"",
                set_timeout=lambda seconds: None,
                monotonic=clock,
                timeout_s=5,
            )

    def test_timeout_error_from_read_maps_to_inbound_timeout(self) -> None:
        clock = _StepClock(step=0.0)

        def read_once(n: int) -> bytes:
            raise TimeoutError("socket timeout")

        with self.assertRaises(InboundTimeout):
            read_bounded_body(
                length=10,
                read_once=read_once,
                set_timeout=lambda seconds: None,
                monotonic=clock,
                timeout_s=5,
            )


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
                allow_mock_egress=True,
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
                allow_mock_egress=True,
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
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _WiderEgress(policy),
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_requires_explicit_egress_mode(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _NoMode(FakeEgress):
            mode = "tls"  # type: ignore[assignment]

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _NoMode(policy),
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_rejects_egress_without_any_mode(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _NoModeAtAll:
            def __init__(self, policy: object) -> None:
                self._policy = policy

            def config(self) -> EgressConfig:
                return EgressConfig.from_policy(policy)

            def send(self, *args: object, **kwargs: object) -> object:
                raise AssertionError("must not send")

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _NoModeAtAll(policy),  # type: ignore[arg-type]
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_rejects_unknown_egress_mode(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _PlaintextEgress(FakeEgress):
            def mode(self) -> str:
                return "plaintext"

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _PlaintextEgress(policy),
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_requires_transport_attestation(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _NoAttestation(FakeEgress):
            transport_attestation = None  # type: ignore[assignment]

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _NoAttestation(policy),
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_rejects_tls_mode_without_verified_attestation(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _UnverifiedTls(FakeEgress):
            def mode(self) -> str:
                return "tls"

            def transport_attestation(self) -> TransportAttestation:
                return TransportAttestation(mode="tls", tls_verified=False, context_owned=True)

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _UnverifiedTls(policy),
                clock=clock,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_rejects_tls_attestation_without_internal_context(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _BorrowedContext(FakeEgress):
            def mode(self) -> str:
                return "tls"

            def transport_attestation(self) -> TransportAttestation:
                return TransportAttestation(mode="tls", tls_verified=True, context_owned=False)

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _BorrowedContext(policy),
                clock=clock,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_rejects_mock_attestation_that_claims_tls(self) -> None:
        policy = make_policy()
        clock = FakeClock()
        issuer = CapabilityIssuer(
            policy,
            clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )

        class _LyingMock(FakeEgress):
            def transport_attestation(self) -> TransportAttestation:
                return TransportAttestation(mode="mock", tls_verified=True, context_owned=True)

        with self.assertRaises(Refused) as caught:
            Broker(
                policy,
                issuer,
                StaticSecretProvider({}),
                _LyingMock(policy),
                clock=clock,
                allow_mock_egress=True,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_broker_refuses_mock_egress_without_explicit_opt_in(self) -> None:
        harness = make_harness()
        with self.assertRaises(Refused) as caught:
            Broker(
                harness.policy,
                harness.issuer,
                StaticSecretProvider({}),
                harness.egress,
                clock=harness.clock,
            )
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_mock_server_requires_loopback_and_clocks(self) -> None:
        harness = make_harness()
        with self.assertRaises(ValueError):
            MockBrokerServer(harness.broker, clock=FakeClock(), host="0.0.0.0")
        with self.assertRaises(TypeError):
            MockBrokerServer(harness.broker, clock="now")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            MockBrokerServer(harness.broker, clock=FakeClock(), monotonic="now")  # type: ignore[arg-type]


class _StepClock:
    """Monotonic clock that advances by a fixed step on every read."""

    def __init__(self, step: float = 10.0, start: float = 100.0) -> None:
        self.now = start
        self.step = step

    def __call__(self) -> float:
        value = self.now
        self.now += self.step
        return value

    def advance(self, seconds: float) -> None:
        self.now += seconds


class IntegrationTestCase(unittest.TestCase):
    ROUTES = (
        RouteRule("GET", "/v1/models"),
        RouteRule("POST", "/v1/chat/completions"),
        RouteRule("POST", "/v1/redirect"),
        RouteRule("POST", "/v1/oversized"),
        RouteRule("POST", "/v1/echo-auth"),
        RouteRule("POST", "/v1/echo-raw-key"),
        RouteRule("POST", "/v1/echo-scheme-key"),
        RouteRule("POST", "/v1/duplicate"),
        RouteRule("POST", "/v1/secrets"),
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
        egress = HttpEgressClient.for_mock(
            self.policy, transport=LoopbackMockTransport(port=self.provider.port)
        )
        self.broker = Broker(
            self.policy, self.issuer, secrets, egress, clock=self.clock, allow_mock_egress=True
        )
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
        decoded = json.loads(base64.b64decode(body["body_b64"]).decode("utf-8"))
        self.assertEqual(decoded["choices"][0]["message"]["content"], "mock-ok")
        self.assertEqual(body["remaining_requests"], 3)

    def test_provider_received_injected_credential_and_canonical_body(self) -> None:
        body = b'{"messages": [], "model": "a04-model"}'
        self.post_request(body=body)
        request = self.provider.requests()[0]
        self.assertEqual(request["headers"]["authorization"], "Bearer " + self.key)
        self.assertEqual(request["body"], b'{"messages":[],"model":"a04-model"}')
        self.assertEqual(
            request["headers"]["host"], f"127.0.0.1:{self.provider.port}"
        )
        self.assertEqual(
            request["headers"]["content-length"],
            str(len(b'{"messages":[],"model":"a04-model"}')),
        )
        self.assertNotIn("transfer-encoding", request["headers"])

    def test_adapter_output_never_contains_the_credential(self) -> None:
        status, body = self.post_request()
        self.assertEqual(status, 200)
        self.assertEqual(self.canary.scan_text(json.dumps(body, sort_keys=True)), ())
        decoded = base64.b64decode(body["body_b64"])
        self.assertEqual(self.canary.scan_bytes(decoded), ())
        parsed = json.loads(decoded)
        for text in (json.dumps(parsed, sort_keys=True),):
            self.assertEqual(self.canary.scan_text(text), ())
        for name, value in body["headers"]:  # type: ignore[misc]
            self.assertEqual(self.canary.scan_text(name), ())
            self.assertEqual(self.canary.scan_text(value), ())
        self.assertEqual(self.canary.scan_text(self.broker.render_events()), ())

    def test_success_audit_has_no_bearer_id_or_raw_path(self) -> None:
        self.post_request()
        rendered = self.broker.render_events()
        self.assertNotIn(self.capability.capability_id, rendered)
        self.assertNotIn('"path"', rendered)
        parsed = json.loads(rendered)[0]
        self.assertEqual(parsed["route_id"], "POST /v1/chat/completions")
        self.assertTrue(parsed["correlation_id"].startswith("corr_"))

    def test_credential_echo_blocked(self) -> None:
        for path in ("/v1/echo-auth", "/v1/echo-raw-key", "/v1/echo-scheme-key"):
            with self.subTest(path=path):
                self.capability = self.issuer.issue(
                    "worker", "task-0042", "session-7", "rev-1", 60
                )
                status, body = self.post_request(path=path)
                self.assertEqual(status, 403)
                self.assertEqual(body["reason"], BrokerReason.CREDENTIAL_LEAK_BLOCKED.value)
                self.assertNotIn(self.key, json.dumps(body))

    def test_response_framing_errors_refused(self) -> None:
        status, body = self.post_request(path="/v1/duplicate")
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.RESPONSE_INVALID.value)

    def test_refusals_do_not_emit_raw_caller_fields(self) -> None:
        poison = "A04CANARYpoison-" + "p" * 40
        self.post_request(origin="https://evil.invalid/" + poison, path="/v1/" + poison)
        rendered = self.broker.render_events()
        self.assertNotIn(poison, rendered)

    def test_plain_http_origin_refused(self) -> None:
        status, body = self.post_request(origin=self.provider.origin.replace("https://", "http://"))
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.HTTPS_REQUIRED.value)

    def test_oversized_envelope_body_refused(self) -> None:
        body = json.dumps({"model": "a04-model", "pad": "x" * 600}).encode()
        status, body_result = self.post_request(body=body)
        # The envelope bounds body_b64 by the configured request policy, before
        # the capability is even consulted.
        self.assertEqual(status, 413)
        self.assertEqual(body_result["reason"], BrokerReason.REQUEST_TOO_LARGE.value)
        self.assertEqual(self.provider.requests(), ())

    def test_caller_credentials_refused(self) -> None:
        status, body = self.post_request(
            headers={"content-type": "application/json", "x-api-key": "stolen"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CALLER_CREDENTIAL_FIELD.value)

    def test_revoked_and_expired_capability_refused(self) -> None:
        self.issuer.revoke(self.capability.capability_id)
        status, body = self.post_request()
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_REVOKED.value)
        self.capability = self.issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        self.clock.advance(61)
        status, body = self.post_request()
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_EXPIRED.value)

    def test_budget_is_enforced_end_to_end(self) -> None:
        for _ in range(self.policy.max_requests_per_capability):
            status, _body = self.post_request()
            self.assertEqual(status, 200)
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_BUDGET_EXHAUSTED.value)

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


class MockServerFramingTests(IntegrationTestCase):
    """Raw HTTP framing is validated before the broker is called."""

    def _raw_request(self, extra_headers: list[str], body: bytes, content_type: str | None = "application/json") -> bytes:
        lines = [
            "POST /broker/request HTTP/1.1",
            "Host: 127.0.0.1",
            f"Content-Length: {len(body)}",
        ]
        if content_type is not None:
            lines.append(f"Content-Type: {content_type}")
        lines.extend(extra_headers)
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    def _exchange(self, raw: bytes) -> bytes:
        return raw_http_exchange(self.server.port, raw)

    def test_duplicate_content_length_refused(self) -> None:
        payload = json.dumps(self.envelope()).encode("utf-8")
        raw = self._raw_request([f"Content-Length: {len(payload)}"], payload)
        response = self._exchange(raw)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())

    def test_transfer_encoding_refused(self) -> None:
        raw = self._raw_request(["Transfer-Encoding: chunked"], b"0\r\n\r\n")
        response = self._exchange(raw)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())

    def test_missing_content_type_refused(self) -> None:
        raw = self._raw_request([], b"{}", content_type=None)
        response = self._exchange(raw)
        self.assertIn(b" 415 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())

    def test_non_json_content_type_refused(self) -> None:
        raw = self._raw_request([], b"{}", content_type="text/plain")
        response = self._exchange(raw)
        self.assertIn(b" 415 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())

    def test_invalid_content_length_refused(self) -> None:
        raw = (
            b"POST /broker/request HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\nContent-Length: +5\r\n\r\n{}"
        )
        response = self._exchange(raw)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())

    def test_valid_envelope_still_works(self) -> None:
        raw = self._raw_request(
            [], json.dumps(self.envelope()).encode("utf-8")
        )
        response = self._exchange(raw)
        self.assertIn(b" 200 ", response.split(b"\r\n", 1)[0])

    def test_malformed_envelope_does_not_sample_the_clock(self) -> None:
        before = self.clock.calls
        raw = self._raw_request([], b"not-json")
        response = self._exchange(raw)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.clock.calls, before)
        self.assertEqual(self.broker.events(), ())

    def test_inbound_reader_uses_single_read_operations(self) -> None:
        observed: list[str] = []
        original = server_module.read_bounded_body

        def spy(*, length: int, read_once, set_timeout, monotonic, timeout_s, chunk=64 * 1024):
            observed.append(getattr(read_once, "__name__", ""))
            return original(
                length=length,
                read_once=read_once,
                set_timeout=set_timeout,
                monotonic=monotonic,
                timeout_s=timeout_s,
                chunk=chunk,
            )

        server_module.read_bounded_body = spy  # type: ignore[assignment]
        try:
            status, _payload = self.post_request()
        finally:
            server_module.read_bounded_body = original  # type: ignore[assignment]
        self.assertEqual(status, 200)
        self.assertEqual(observed, ["read1"])

    def test_incremental_header_input_cannot_outlive_the_deadline(self) -> None:
        step_clock = _StepClock(step=4.0)
        server = MockBrokerServer(
            self.broker, clock=self.clock, monotonic=step_clock
        ).start()
        self.addCleanup(server.stop)
        payload = json.dumps(self.envelope()).encode("utf-8")
        raw = self._raw_request([], payload)
        response = raw_http_exchange(server.port, raw)
        head, _, body = response.partition(b"\r\n\r\n")
        self.assertIn(b" 408 ", head.split(b"\r\n", 1)[0])
        self.assertEqual(json.loads(body), {"ok": False, "reason": BrokerReason.TIMEOUT.value})
        self.assertEqual(self.broker.events(), ())
        self.assertEqual(self.provider.requests(), ())

    def test_slow_incremental_headers_cut_by_absolute_deadline(self) -> None:
        clock = _StepClock(step=0.0)
        request_line = b"POST /broker/request HTTP/1.1\r\n"
        first_header = b"Host: 127.0.0.1\r\n"
        progress = request_line + first_header + b"Co"
        read = bytearray()
        used_timeouts: list[float] = []
        written = bytearray()
        assert_equal = self.assertEqual

        class _ScriptedSocket:
            def makefile(self, *args: object) -> io.BytesIO:
                return io.BytesIO()

            def settimeout(self, timeout: float) -> None:
                self.timeout = timeout

            def recv(self, size: int) -> bytes:
                assert_equal(size, 1)
                index = len(read)
                used_timeouts.append(self.timeout)
                delays = {0: 4.0, len(request_line): 2.5, len(progress) - 1: 2.75}
                clock.advance(delays.get(index, 0.0))
                chunk = progress[index : index + 1]
                if not chunk:
                    raise AssertionError("request read past its deadline")
                read.extend(chunk)
                return chunk

            def sendall(self, data: bytes) -> None:
                written.extend(data)

        broker = mock.Mock(wraps=self.broker)
        trusted_clock = mock.Mock(wraps=self.clock)
        server = SimpleNamespace(
            broker=broker, clock=trusted_clock, monotonic=clock, endpoint="/broker/request"
        )
        server_module._BrokerHandler(_ScriptedSocket(), ("127.0.0.1", 12345), server)
        self.assertEqual(read, progress)
        self.assertEqual(used_timeouts[0], 5.0)
        self.assertEqual(used_timeouts[len(request_line)], 5.0)
        self.assertEqual(used_timeouts[len(request_line) + 1 :], [2.5] * (len(first_header) + 1))
        head, body = written.split(b"\r\n\r\n", 1)
        self.assertIn(b" 408 ", head.split(b"\r\n", 1)[0])
        self.assertIn(b"Connection: close", head)
        self.assertEqual(json.loads(body), {"ok": False, "reason": BrokerReason.TIMEOUT.value})
        trusted_clock.assert_not_called()
        self.assertEqual(broker.mock_calls, [])
        self.assertEqual(self.broker.events(), ())
        self.assertEqual(self.provider.requests(), ())

    def test_malformed_header_line_refused(self) -> None:
        payload = json.dumps(self.envelope()).encode("utf-8")
        raw = (
            b"POST /broker/request HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode("ascii")
            # The malformed line is after the valid framing headers, so a
            # parser that only inspects the parsed list still sees valid framing;
            # only the defect check refuses it.
            + b"BrokenHeaderWithoutColon\r\n\r\n"
            + payload
        )
        response = self._exchange(raw)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertEqual(self.broker.events(), ())
        self.assertEqual(self.provider.requests(), ())

    def test_inbound_deadline_refused(self) -> None:
        step_clock = _StepClock(step=10.0)
        server = MockBrokerServer(self.broker, clock=self.clock, monotonic=step_clock).start()
        self.addCleanup(server.stop)
        payload = json.dumps(self.envelope()).encode("utf-8")
        raw = self._raw_request([], payload)
        response = raw_http_exchange(server.port, raw)
        head, _, body = response.partition(b"\r\n\r\n")
        self.assertIn(b" 408 ", head.split(b"\r\n", 1)[0])
        self.assertEqual(json.loads(body), {"ok": False, "reason": BrokerReason.TIMEOUT.value})
        self.assertEqual(self.broker.events(), ())
        self.assertEqual(self.provider.requests(), ())

    def test_clock_sampled_after_decode(self) -> None:
        self.clock.advance_on_call(self.clock.calls + 1, 61)  # first sample expires the capability
        status, body = self.post_request()
        self.assertEqual(status, 403)
        self.assertEqual(body["reason"], BrokerReason.CAPABILITY_EXPIRED.value)
        self.assertEqual(self.provider.requests(), ())

    def test_body_b64_policy_limit(self) -> None:
        policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=self.ROUTES,
            model_allowlist=frozenset({"a04-model"}),
            max_request_bytes=100 << 10,
            max_response_bytes=2048,
            request_timeout_s=5,
        )
        issuer = CapabilityIssuer(
            policy,
            self.clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        secrets = StaticSecretProvider(
            {self.provider.origin: ProviderCredential("Authorization", self.key)}
        )
        egress = HttpEgressClient.for_mock(
            policy, transport=LoopbackMockTransport(port=self.provider.port)
        )
        broker = Broker(
            policy, issuer, secrets, egress, clock=self.clock, allow_mock_egress=True
        )
        server = MockBrokerServer(broker, clock=self.clock).start()
        self.addCleanup(server.stop)
        capability = issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)

        accepted = json.dumps({"model": "a04-model", "pad": "x" * 60000}).encode()
        envelope = make_envelope(
            capability,
            origin=self.provider.origin,
            method="POST",
            path="/v1/chat/completions",
            headers={"content-type": "application/json"},
            body=accepted,
        )
        status, _body = post_json(server.url, envelope, expected_port=server.port)
        self.assertEqual(status, 200)

        rejected_body = json.dumps({"model": "a04-model", "pad": "x" * (100 << 10)}).encode()
        envelope = make_envelope(
            capability,
            origin=self.provider.origin,
            method="POST",
            path="/v1/chat/completions",
            headers={"content-type": "application/json"},
            body=rejected_body,
        )
        status, body = post_json(server.url, envelope, expected_port=server.port)
        self.assertEqual(status, 413)
        self.assertEqual(body["reason"], BrokerReason.REQUEST_TOO_LARGE.value)

    def test_test_http_client_rejects_malformed_authority(self) -> None:
        calls: list[object] = []

        class _SpyOpener:
            def open(self, *args: object, **kwargs: object) -> object:
                calls.append(args)
                raise AssertionError("opener must not be used for a malformed authority")

        userinfo = "user" + ":" + "credential"
        for url in (
            f"http://{userinfo}@127.0.0.1:{self.server.port}/broker/request",
            f"http://127.0.0.1:{self.server.port + 1}/broker/request",
            f"https://127.0.0.1:{self.server.port}/broker/request",
        ):
            with self.subTest(url=url):
                with self.assertRaises(AssertionError):
                    post_raw(
                        url,
                        b"{}",
                        expected_port=self.server.port,
                        opener=_SpyOpener(),  # type: ignore[arg-type]
                    )
        self.assertEqual(calls, [])




class MockHeaderLimitTests(unittest.TestCase):
    """Authenticated header violations use the broker's shared limits."""

    ROUTES = (RouteRule("POST", "/v1/chat/completions"),)

    def setUp(self) -> None:
        self.clock = FakeClock()
        self.policy = make_policy(
            allowed_origins=frozenset({"https://provider.invalid"}),
            allowed_routes=self.ROUTES,
            max_request_bytes=4096,
            max_response_bytes=1024,
            request_timeout_s=5,
        )
        self.issuer = CapabilityIssuer(
            self.policy,
            self.clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        self.egress = FakeEgress(self.policy)
        self.broker = Broker(
            self.policy,
            self.issuer,
            StaticSecretProvider(
                {"https://provider.invalid": ProviderCredential("Authorization", SECRET)}
            ),
            self.egress,
            clock=self.clock,
            allow_mock_egress=True,
        )
        self.server = MockBrokerServer(self.broker, clock=self.clock).start()
        self.addCleanup(self.server.stop)
        self.capability = self.issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)

    def _post(self, headers: dict[str, str]) -> tuple[int, dict[str, object]]:
        envelope = make_envelope(
            self.capability,
            origin="https://provider.invalid",
            method="POST",
            path="/v1/chat/completions",
            headers=headers,
            body=b'{"model":"a04-model"}',
        )
        return post_json(self.server.url, envelope, expected_port=self.server.port)

    def test_value_within_shared_limit_is_accepted(self) -> None:
        status, _payload = self._post(
            {"content-type": "application/json", "accept": "a" * 900}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(self.egress.calls), 1)
        self.assertIs(self.issuer.is_revoked(self.capability.capability_id), False)

    def _assert_overflow_revokes_and_audits(self, headers: dict[str, str]) -> None:
        status, payload = self._post(headers)
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], BrokerReason.HEADER_TOO_LARGE.value)
        self.assertTrue(self.issuer.is_revoked(self.capability.capability_id))
        self.assertEqual(self.egress.calls, [])
        self.assertEqual(len(self.broker.events()), 1)
        event = self.broker.events()[-1]
        self.assertEqual(event.reason, BrokerReason.HEADER_TOO_LARGE)
        status, payload = self._post({"content-type": "application/json"})
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], BrokerReason.CAPABILITY_REVOKED.value)

    def test_value_above_shared_limit_revokes_and_audits(self) -> None:
        self._assert_overflow_revokes_and_audits(
            {"content-type": "application/json", "accept": "a" * 1100}
        )

    def test_name_above_shared_limit_revokes_and_audits(self) -> None:
        self._assert_overflow_revokes_and_audits({"a" * 65: "value"})

    def test_name_above_generic_json_key_limit_revokes_and_audits(self) -> None:
        self._assert_overflow_revokes_and_audits({"a" * 257: "value"})

    def test_count_above_shared_limit_revokes_and_audits(self) -> None:
        self._assert_overflow_revokes_and_audits({f"x-test-{index}": "value" for index in range(17)})

    def test_aggregate_above_shared_limit_revokes_and_audits(self) -> None:
        self._assert_overflow_revokes_and_audits({
            name: "a" * 1024 for name in ("accept", "content-type", "user-agent", "x-opencode-session")
        })


class SanitisedRefusalTests(unittest.TestCase):
    """Parser/transport failures must not retain raw provider text."""

    def setUp(self) -> None:
        self.canary = CanarySet.synthetic("a04-refusal-sanitise")
        self.marker = self.canary.provider_key()

    @staticmethod
    def _format(exc: BaseException) -> str:
        import traceback

        return "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        )

    def _assert_clean(self, exc: BaseException) -> None:
        formatted = self._format(exc)
        self.assertNotIn(self.marker, formatted)
        self.assertNotIn(self.marker, str(exc))
        self.assertNotIn(self.marker, repr(exc))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)

    def test_malformed_json_refusal_is_sanitised(self) -> None:
        from agent_loop.broker.jsonstrict import parse_json

        body = ('{"x":"' + self.marker + '"').encode()  # truncated JSON
        with self.assertRaises(Refused) as caught:
            parse_json(body, reason=BrokerReason.REQUEST_INVALID, max_bytes=4096)
        self._assert_clean(caught.exception)

    def test_duplicate_json_key_refusal_is_sanitised(self) -> None:
        from agent_loop.broker.jsonstrict import parse_json

        body = ('{"' + self.marker + '":1,"' + self.marker + '":2}').encode()
        with self.assertRaises(Refused) as caught:
            parse_json(body, reason=BrokerReason.REQUEST_INVALID, max_bytes=4096)
        self._assert_clean(caught.exception)

    def test_broker_malformed_response_refusal_is_sanitised(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        body = ('{"ok":true,"x":"' + self.marker + '"').encode()
        harness.egress.response = make_egress_response(body=body)
        with self.assertRaises(Refused) as caught:
            harness.broker.handle(capability, make_request(harness), EPOCH)
        self._assert_clean(caught.exception)

    def test_broker_duplicate_response_key_refusal_is_sanitised(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        body = ('{"' + self.marker + '":1,"' + self.marker + '":2}').encode()
        harness.egress.response = make_egress_response(body=body)
        with self.assertRaises(Refused) as caught:
            harness.broker.handle(capability, make_request(harness), EPOCH)
        self._assert_clean(caught.exception)

    def test_transport_refusal_is_sanitised(self) -> None:
        from tests.a04.support import RawResponseServer

        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 2\r\n"
            + f"{self.marker}\r\n".encode()
            + b"Content-Type: application/json\r\n\r\n{}"
        )
        server = RawResponseServer(payload).start()
        self.addCleanup(server.stop)
        policy = make_policy(
            allowed_origins=frozenset({f"https://127.0.0.1:{server.port}"}),
            allowed_routes=(RouteRule("POST", "/v1/chat/completions"),),
        )
        client = HttpEgressClient.for_mock(
            policy, transport=LoopbackMockTransport(port=server.port)
        )
        with self.assertRaises(Refused) as caught:
            client.send(
                f"https://127.0.0.1:{server.port}",
                "POST",
                "/v1/chat/completions",
                {},
                b"{}",
            )
        self._assert_clean(caught.exception)


class MockEnvelopeAuthorizationTests(unittest.TestCase):
    """A policy-size 413 authenticates the claim first and revokes it."""

    ROUTES = (RouteRule("POST", "/v1/chat/completions"),)

    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=2048).start()
        self.addCleanup(self.provider.stop)
        self.clock = FakeClock()
        self.policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=self.ROUTES,
            max_request_bytes=10,
            max_response_bytes=1024,
            request_timeout_s=5,
        )
        self.issuer = CapabilityIssuer(
            self.policy,
            self.clock,
            id_factory=CountingIdFactory(),
            correlation_factory=CountingCorrelationFactory(),
        )
        self.secrets = StaticSecretProvider(
            {self.provider.origin: ProviderCredential("Authorization", SECRET)}
        )
        self.egress = FakeEgress(self.policy)
        self.broker = Broker(
            self.policy,
            self.issuer,
            self.secrets,
            self.egress,
            clock=self.clock,
            allow_mock_egress=True,
        )
        self.server = MockBrokerServer(self.broker, clock=self.clock).start()
        self.addCleanup(self.server.stop)
        self.capability = self.issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)

    def _post(self, body: bytes) -> tuple[int, dict[str, object]]:
        envelope = make_envelope(
            self.capability,
            origin=self.provider.origin,
            method="POST",
            path="/v1/chat/completions",
            headers={"content-type": "application/json"},
            body=body,
        )
        return post_json(self.server.url, envelope, expected_port=self.server.port)

    def test_encoded_length_overflow_revokes_the_capability(self) -> None:
        body = b"x" * 13  # 20 base64 chars, above the 16-char policy limit
        status, payload = self._post(body)
        self.assertEqual(status, 413)
        self.assertEqual(payload["reason"], BrokerReason.REQUEST_TOO_LARGE.value)
        self.assertTrue(self.issuer.is_revoked(self.capability.capability_id))
        self.assertEqual(self.egress.calls, [])
        status, payload = self._post(b"{}")
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], BrokerReason.CAPABILITY_REVOKED.value)

    def test_decoded_length_overflow_revokes_the_capability(self) -> None:
        body = b"x" * 11  # encoded is exactly the limit, decoded exceeds policy
        status, payload = self._post(body)
        self.assertEqual(status, 413)
        self.assertEqual(payload["reason"], BrokerReason.REQUEST_TOO_LARGE.value)
        self.assertTrue(self.issuer.is_revoked(self.capability.capability_id))
        status, payload = self._post(b"{}")
        self.assertEqual(payload["reason"], BrokerReason.CAPABILITY_REVOKED.value)

    def test_overflow_with_unknown_claim_is_auth_refusal_not_413(self) -> None:
        self.capability = dataclasses.replace(
            self.capability, capability_id="cap_" + "f" * 32
        )
        status, payload = self._post(b"x" * 13)
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], BrokerReason.CAPABILITY_UNKNOWN.value)

    def test_overflow_refusal_is_audited_without_the_body(self) -> None:
        self._post(b"x" * 13)
        event = self.broker.events()[-1]
        self.assertFalse(event.allowed)
        self.assertEqual(event.reason, BrokerReason.REQUEST_TOO_LARGE)
        self.assertNotIn("x" * 13, self.broker.render_events())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
