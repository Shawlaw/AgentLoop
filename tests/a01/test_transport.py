"""Broker request/response validation, header immutability and deadline tests (R2)."""

from __future__ import annotations

import unittest
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

from agent_loop.providers.opencode_go import (
    ALLOWED_METHODS,
    MAX_RESPONSE_HEADERS,
    BrokerRequest,
    BrokerResponse,
    BrokerTransport,
    ConfigInvalid,
    DeadlineExceeded,
    HeaderForbidden,
    LiveExecutionBlocked,
    MockTransport,
    OriginNotAllowed,
    ProtocolViolation,
    ProviderError,
    ReasonCode,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    SESSION_HEADER,
    SessionId,
    TlsRequired,
    TransportTimeout,
    is_json_content_type,
    request_size,
    response_size,
)

from . import support

REQUEST_UA = support.USER_AGENT


class _UnexpandableMapping(Mapping):
    """Mapping whose iteration must never be reached for oversized input."""

    def __init__(self) -> None:
        self.iterated = False

    def __len__(self) -> int:
        return 1_000_000

    def __iter__(self):
        self.iterated = True
        raise AssertionError("oversized mapping must be rejected by len()")

    def __getitem__(self, key: object) -> object:
        self.iterated = True
        raise AssertionError("oversized mapping must be rejected by len()")


class _ExplosiveHeaderName(str):
    """String whose normalization must never run for an overlong header name."""

    def lower(self) -> str:
        raise AssertionError("header name normalized before length check")


class BrokerRequestTests(unittest.TestCase):
    def test_valid_request_is_normalized_and_immutable(self) -> None:
        request = support.broker_request(method="post")
        self.assertEqual(request.method, "POST")
        self.assertEqual(
            request.headers,
            {"content-type": "application/json", "user-agent": REQUEST_UA},
        )
        self.assertEqual(request.session, SessionId(support.SESSION_VALUE))
        with self.assertRaises(TypeError):
            request.headers["x-evil"] = "1"  # type: ignore[index]
        with self.assertRaises(TypeError):
            del request.headers["content-type"]  # type: ignore[attr-defined]

    def test_headers_are_detached_from_the_caller_mapping(self) -> None:
        caller_headers = support.request_headers()
        request = support.broker_request(headers=caller_headers)
        caller_headers["x-late"] = "1"
        self.assertNotIn("x-late", request.headers)

    def test_session_header_is_never_accepted_from_headers(self) -> None:
        for name in (SESSION_HEADER, SESSION_HEADER.upper(), "X-OpenCode-Session"):
            with self.subTest(name=name):
                headers = {"content-type": "application/json", name: support.SESSION_VALUE}
                with self.assertRaises(HeaderForbidden) as caught:
                    support.broker_request(headers=headers)
                self.assertIs(caught.exception.reason, ReasonCode.HEADER_FORBIDDEN)

    def test_non_allowlisted_and_credential_headers_are_rejected(self) -> None:
        for name in ("x-custom", "content-length", "host", "connection", "authorization", "cookie"):
            with self.subTest(name=name):
                headers = {"content-type": "application/json", name: "value"}
                with self.assertRaises(HeaderForbidden):
                    support.broker_request(headers=headers)
        for name in ("authorization", "cookie", "set-cookie", "proxy-authorization"):
            with self.subTest(name=name):
                with self.assertRaises(HeaderForbidden):
                    support.broker_request(headers={name: "canary"})

    def test_rejects_too_many_request_headers_before_copying(self) -> None:
        headers = {
            "content-type": "application/json",
            "user-agent": REQUEST_UA,
            "x-extra": "value",
        }
        with self.assertRaises(ConfigInvalid) as caught:
            support.broker_request(headers=headers)
        self.assertIn("headers:count", caught.exception.detail)

        evil = _UnexpandableMapping()
        with self.assertRaises(ConfigInvalid) as caught:
            support.broker_request(headers=evil)  # type: ignore[arg-type]
        self.assertIn("headers:count", caught.exception.detail)
        self.assertFalse(evil.iterated)

    def test_session_is_required_and_validated(self) -> None:
        with self.assertRaises(ConfigInvalid):
            BrokerRequest(
                origin=support.ORIGIN,
                method="POST",
                path="/inference",
                headers=support.request_headers(),
                body=b"{}",
                session=None,
            )
        with self.assertRaises(ConfigInvalid):
            support.broker_request(session="short")  # type: ignore[arg-type]

    def test_content_type_must_be_exact_json_essence(self) -> None:
        accepted = support.broker_request(
            headers={
                "content-type": "application/json; charset=utf-8",
                "user-agent": REQUEST_UA,
            }
        )
        self.assertIn("content-type", accepted.headers)
        for value in (
            "application/json-patch+json",
            "application/jsonx",
            "application/x-json",
            "text/json",
            "application/json; charset=latin-1",
            "application/json;",
            "application/json; charset",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(
                        headers={"content-type": value, "user-agent": REQUEST_UA}
                    )

    def test_post_requires_content_type_but_get_does_not(self) -> None:
        with self.assertRaises(ConfigInvalid):
            support.broker_request(headers={"user-agent": REQUEST_UA})
        get_request = support.broker_request(
            method="GET", headers={"user-agent": REQUEST_UA}, body=b""
        )
        self.assertEqual(get_request.method, "GET")

    def test_overlong_header_names_are_rejected_before_normalization(self) -> None:
        name = _ExplosiveHeaderName("X" * 5000)
        with self.assertRaises(ConfigInvalid) as caught:
            support.broker_request(headers={name: "value"})
        self.assertIn("name_length", caught.exception.detail)
        with self.assertRaises(ConfigInvalid) as caught:
            BrokerResponse(status=200, headers={name: "value"}, body=b"")
        self.assertIn("name_length", caught.exception.detail)

        egress = support.RecordingEgress()
        transport = BrokerTransport(
            support.verified_pin(), egress, clock=support.FixedClock()
        )
        request = support.broker_request()
        object.__setattr__(request, "headers", {name: "value"})
        with self.assertRaises(ConfigInvalid) as caught:
            transport.send(request)
        self.assertIn("name_length", caught.exception.detail)
        self.assertEqual(egress.calls, [])

    def test_rejects_absolute_or_url_paths(self) -> None:
        for path in (
            "https://evil.test.invalid/x",
            "//evil.test.invalid/x",
            "inference",
            "",
            "/inference?query=1#frag",
            "/inference?query=1",
            "/inference#frag",
            "/inference with space",
            "/inference\\..\\x",
            "/inference%zz",
            "/inference%2",
        ):
            with self.subTest(path=path):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(path=path)

    def test_rejects_dot_segments_and_ambiguous_escapes(self) -> None:
        for path in (
            "/a/../b",
            "/a/./b",
            "/..",
            "/inference%2Fv1",
            "/inference%2fv1",
            "/a%5Cb",
            "/a%5cb",
            "/a%2Eb",
            "/%2e%2e/x",
            "/%252e%252e/x",
            "/inference%00",
            "/caf%C3%A9",
            "/a%7Fb",
            "/a%7fb",
            "/a%3Fb",
            "/a%3fb",
            "/a%23b",
            "/a%09b",
        ):
            with self.subTest(path=path):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(path=path)

    def test_accepts_unambiguous_percent_encoded_path(self) -> None:
        for path in ("/inference%20v1", "/inference%2Dv1"):
            with self.subTest(path=path):
                request = support.broker_request(path=path)
                self.assertEqual(request.path, path)

    def test_rejects_disallowed_methods_and_bad_origins(self) -> None:
        for method in ("PUT", "DELETE", "TRACE", "", 42):
            with self.subTest(method=method):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(method=method)
        for origin in (
            "ftp://broker.test.invalid",
            "broker.test.invalid",
            "https://user:pass@broker.test.invalid",
            "https://broker.test.invalid/path",
            42,
            "",
        ):
            with self.subTest(origin=origin):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(origin=origin)

    def test_rejects_malformed_headers_and_body(self) -> None:
        for headers in (
            {"bad header": "value"},
            {"header:name": "value"},
            {1: "value"},
            {"x-a": 1},
            "x-a: b",
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(headers=headers)
        # Value malformation under an allowlisted name is a config error; a
        # non-allowlisted name is rejected by the allowlist first.
        with self.assertRaises(ConfigInvalid) as caught:
            support.broker_request(headers={"content-type": "application/json", "user-agent": "bad\nvalue"})
        self.assertIn("value_charset", caught.exception.detail)
        with self.assertRaises(HeaderForbidden):
            support.broker_request(headers={"content-type": "application/json", "x-a": "bad\nvalue"})
        for body in ("text", 42, None):
            with self.subTest(body=body):
                with self.assertRaises(ConfigInvalid):
                    support.broker_request(body=body)

    def test_repr_is_metadata_only(self) -> None:
        request = support.broker_request(
            body=b'{"task":{"prompt":"canary-prompt"}}',
            headers={
                "content-type": "application/json",
                "user-agent": "canary-agent/1",
            },
        )
        rendered = repr(request)
        self.assertIn("BrokerRequest(", rendered)
        self.assertIn("body_bytes=", rendered)
        self.assertNotIn("canary-prompt", rendered)
        self.assertNotIn("canary-agent", rendered)
        self.assertNotIn(support.SESSION_VALUE, rendered)
        self.assertNotIn("application/json", rendered)


class BrokerResponseTests(unittest.TestCase):
    def test_normalizes_header_case_and_body_type(self) -> None:
        response = BrokerResponse(
            status=200,
            headers={"Content-Type": "application/json", "Retry-After": "5"},
            body=bytearray(b"x"),
        )
        self.assertEqual(response.headers, {"content-type": "application/json", "retry-after": "5"})
        self.assertEqual(response.body, b"x")
        self.assertEqual(response.header("Content-Type"), "application/json")
        self.assertIsNone(response.header("x-absent"))
        with self.assertRaises(TypeError):
            response.headers["x"] = "y"  # type: ignore[index]

    def test_rejects_invalid_status_and_body(self) -> None:
        for status in (99, 600, True, "200"):
            with self.subTest(status=status):
                with self.assertRaises(ConfigInvalid):
                    BrokerResponse(status=status, headers={}, body=b"")  # type: ignore[arg-type]
        for body in ("text", 42):
            with self.subTest(body=body):
                with self.assertRaises(ConfigInvalid):
                    BrokerResponse(status=200, headers={}, body=body)  # type: ignore[arg-type]

    def test_rejects_case_collision_and_credential_headers(self) -> None:
        with self.assertRaises(ConfigInvalid):
            BrokerResponse(status=200, headers={"x-a": "1", "X-A": "2"}, body=b"")
        with self.assertRaises(HeaderForbidden):
            BrokerResponse(status=200, headers={"authorization": "canary"}, body=b"")

    def test_rejects_oversized_header_mapping_before_iteration(self) -> None:
        headers = _UnexpandableMapping()
        with self.assertRaises(ConfigInvalid) as caught:
            BrokerResponse(status=200, headers=headers, body=b"")
        self.assertEqual(caught.exception.detail, "headers:count")
        self.assertFalse(headers.iterated)

    def test_caps_header_iteration_when_mapping_underreports_length(self) -> None:
        class UnderreportedHeaders(dict[str, str]):
            def __len__(self) -> int:
                return 0

            def items(self):
                for index in range(MAX_RESPONSE_HEADERS + 1):
                    yield f"x-test-{index}", "v"
                raise AssertionError("header iteration continued past the count limit")

        with self.assertRaises(ConfigInvalid) as caught:
            BrokerResponse(status=200, headers=UnderreportedHeaders(), body=b"")
        self.assertEqual(caught.exception.detail, "headers:count")

    def test_repr_is_metadata_only(self) -> None:
        response = BrokerResponse(
            status=429, headers={"retry-after": "canary-value"}, body=b"canary-body"
        )
        rendered = repr(response)
        self.assertIn("status=429", rendered)
        self.assertIn("body_bytes=11", rendered)
        self.assertNotIn("canary-value", rendered)
        self.assertNotIn("canary-body", rendered)


class JsonContentTypeTests(unittest.TestCase):
    def test_exact_essence_is_accepted(self) -> None:
        for value in ("application/json", "Application/JSON", " application/json "):
            with self.subTest(value=value):
                self.assertTrue(is_json_content_type(value))
        for value in (
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
            'application/json; charset="utf-8"',
            "application/json; charset = utf-8",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_json_content_type(value))

    def test_look_alikes_and_bad_parameters_are_rejected(self) -> None:
        for value in (
            "application/json-patch+json",
            "application/jsonx",
            "application/json.application",
            "text/json",
            "application/json; charset=latin-1",
            "application/json; boundary=x",
            "application/json;",
            "application/json; charset",
            "application/json; =utf-8",
            # duplicate declarations and unbalanced quoting (R3/A01-R2-13)
            "application/json; charset=utf-8; charset=utf-8",
            'application/json; charset="utf-8',
            'application/json; charset=""utf-8""',
            'application/json; charset="utf-8"x',
            "application/json; charset=utf-8;",
            "",
            None,
            42,
        ):
            with self.subTest(value=value):
                self.assertFalse(is_json_content_type(value))


class BrokerTransportTests(unittest.TestCase):
    def transport(self, *, pin=None, result: object = (200, {}, b""), clock=None, on_send=None):
        pin = support.verified_pin() if pin is None else pin
        if clock is None:
            clock = support.FixedClock()
        egress = support.RecordingEgress(result=result, on_send=on_send)
        return BrokerTransport(pin, egress, clock=clock), egress

    def test_unverified_pin_blocks_before_egress(self) -> None:
        transport, egress = self.transport(pin=support.unverified_pin())
        with self.assertRaises(LiveExecutionBlocked) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)
        self.assertEqual(egress.calls, [])

    def test_handoff_revalidates_tampered_headers(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        object.__setattr__(request, "headers", {"x-evil": "1"})
        with self.assertRaises(HeaderForbidden):
            transport.send(request)
        self.assertEqual(egress.calls, [])

    def test_handoff_rejects_session_header_smuggled_into_headers(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        object.__setattr__(
            request,
            "headers",
            {SESSION_HEADER: support.SESSION_VALUE, "content-type": "application/json"},
        )
        with self.assertRaises(HeaderForbidden):
            transport.send(request)
        self.assertEqual(egress.calls, [])

    def test_handoff_rejects_tampered_session(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        object.__setattr__(request, "session", "not-a-session")
        with self.assertRaises(HeaderForbidden):
            transport.send(request)
        self.assertEqual(egress.calls, [])

    def test_handoff_rejects_tampered_path(self) -> None:
        for path in (
            "/a/../b",
            "/inference%2Fv1",
            "https://evil.test.invalid/x",
            "/a%7Fb",
            "/a%3Fb",
            "/a%23b",
        ):
            with self.subTest(path=path):
                transport, egress = self.transport()
                request = support.broker_request()
                object.__setattr__(request, "path", path)
                with self.assertRaises(ConfigInvalid):
                    transport.send(request)
                self.assertEqual(egress.calls, [])

    def test_handoff_revalidates_header_values(self) -> None:
        for headers in (
            {"content-type": "application/json", "user-agent": "bad\nvalue"},
            {"content-type": "application/json", "user-agent": "x" * 4097},
            {"content-type": "application/json", "user-agent": "café"},
        ):
            with self.subTest(headers=headers):
                transport, egress = self.transport()
                request = support.broker_request()
                object.__setattr__(request, "headers", headers)
                with self.assertRaises(ConfigInvalid):
                    transport.send(request)
                self.assertEqual(egress.calls, [])

    def test_handoff_rejects_oversized_header_mapping_early(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        evil = _UnexpandableMapping()
        object.__setattr__(request, "headers", evil)
        with self.assertRaises(ConfigInvalid) as caught:
            transport.send(request)
        self.assertIn("headers:count", caught.exception.detail)
        self.assertFalse(evil.iterated)
        self.assertEqual(egress.calls, [])

    def test_boundary_clock_deadline_overflow_is_stable(self) -> None:
        transport, egress = self.transport(
            clock=lambda: datetime.max.replace(tzinfo=timezone.utc)
        )
        with self.assertRaises(DeadlineExceeded) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(egress.calls, [])

    def test_handoff_revalidates_mutated_session_string(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        session = request.session
        assert isinstance(session, SessionId)
        object.__setattr__(session, "value", "bad session with spaces")
        with self.assertRaises(HeaderForbidden) as caught:
            transport.send(request)
        self.assertIn("session.invalid", caught.exception.detail)
        self.assertEqual(egress.calls, [])

    def test_handoff_rejects_tampered_method_and_body(self) -> None:
        transport, egress = self.transport()
        request = support.broker_request()
        object.__setattr__(request, "method", "DELETE")
        with self.assertRaises(ConfigInvalid):
            transport.send(request)
        self.assertEqual(egress.calls, [])

        transport, egress = self.transport()
        request = support.broker_request()
        object.__setattr__(request, "body", "text")
        with self.assertRaises(ConfigInvalid):
            transport.send(request)
        self.assertEqual(egress.calls, [])

    def test_http_origin_is_rejected(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(TlsRequired) as caught:
            transport.send(support.broker_request(origin="http://broker.test.invalid"))
        self.assertIs(caught.exception.reason, ReasonCode.TLS_REQUIRED)
        self.assertEqual(egress.calls, [])

    def test_non_allowlisted_origin_is_rejected(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(OriginNotAllowed) as caught:
            transport.send(support.broker_request(origin=support.OTHER_ORIGIN))
        self.assertIs(caught.exception.reason, ReasonCode.ORIGIN_NOT_ALLOWED)
        self.assertEqual(egress.calls, [])

    def test_request_over_limit_is_rejected_before_egress(self) -> None:
        transport, egress = self.transport(pin=support.verified_pin(max_request_bytes=8))
        with self.assertRaises(RequestTooLarge) as caught:
            transport.send(support.broker_request(body=b"x" * 32))
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertEqual(egress.calls, [])

    def test_valid_request_binds_pin_timeouts_and_session(self) -> None:
        pin = support.verified_pin(connect_timeout_s=7.0, max_total_s=90.0)
        transport, egress = self.transport(
            pin=pin, result=(200, {"Content-Type": "application/json"}, b"{}")
        )
        response = transport.send(support.broker_request())
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers, {"content-type": "application/json"})
        self.assertEqual(len(egress.calls), 1)
        call = egress.calls[0]
        self.assertEqual(call["origin"], support.ORIGIN)
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["path"], "/inference")
        self.assertEqual(call["body"], b"{}")
        self.assertEqual(call["connect_timeout_s"], 7.0)
        # Deadline default = transport clock now + pin.max_total_s.
        self.assertEqual(call["deadline"], support.FIXED_NOW + timedelta(seconds=90))
        # Session header is derived from the validated session at handoff.
        self.assertEqual(call["headers"][SESSION_HEADER], support.SESSION_VALUE)
        self.assertEqual(
            set(call["headers"]),
            {"content-type", "user-agent", SESSION_HEADER},
        )

    def test_explicit_deadline_is_forwarded(self) -> None:
        transport, egress = self.transport()
        deadline = support.FIXED_NOW + timedelta(seconds=5)
        transport.send(support.broker_request(), deadline=deadline)
        self.assertEqual(egress.calls[0]["deadline"], deadline)

    def test_explicit_deadline_later_than_pin_is_capped(self) -> None:
        pin = support.verified_pin(connect_timeout_s=5.0, max_total_s=30.0)
        transport, egress = self.transport(pin=pin)
        transport.send(
            support.broker_request(), deadline=support.FIXED_NOW + timedelta(seconds=120)
        )
        # The earlier of caller-supplied and pin-derived deadline wins.
        self.assertEqual(
            egress.calls[0]["deadline"], support.FIXED_NOW + timedelta(seconds=30)
        )

    def test_expired_deadline_blocks_egress(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(DeadlineExceeded) as caught:
            transport.send(
                support.broker_request(),
                deadline=support.FIXED_NOW - timedelta(seconds=1),
            )
        self.assertIs(caught.exception.reason, ReasonCode.DEADLINE_EXCEEDED)
        self.assertEqual(egress.calls, [])

    def test_response_after_deadline_is_refused(self) -> None:
        clock = support.ManualClock()
        transport, egress = self.transport(
            pin=support.verified_pin(max_total_s=10.0),
            clock=clock,
            on_send=lambda: clock.advance(seconds=11),
        )
        with self.assertRaises(DeadlineExceeded):
            transport.send(support.broker_request())
        self.assertEqual(len(egress.calls), 1)

    def test_naive_deadline_is_rejected(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(ConfigInvalid):
            transport.send(
                support.broker_request(), deadline=support.FIXED_NOW.replace(tzinfo=None)
            )
        self.assertEqual(egress.calls, [])

    def test_invalid_clock_is_rejected(self) -> None:
        transport, _ = self.transport(clock=lambda: "not-a-clock")
        with self.assertRaises(ConfigInvalid):
            transport.send(support.broker_request())

    def test_broker_clock_with_out_of_range_utc_offset_is_stable(self) -> None:
        moment = support.FIXED_NOW.replace(tzinfo=support.OutOfRangeTimezone())
        transport, egress = self.transport(clock=support.FixedClock(moment))
        with self.assertRaises(ConfigInvalid) as caught:
            transport.send(support.broker_request())
        self.assertEqual(caught.exception.detail, "clock.invalid")
        self.assertEqual(egress.calls, [])

    def test_broker_deadline_with_out_of_range_utc_offset_is_stable(self) -> None:
        moment = support.FIXED_NOW.replace(tzinfo=support.OutOfRangeTimezone())
        transport, egress = self.transport()
        with self.assertRaises(ConfigInvalid) as caught:
            transport.send(support.broker_request(), deadline=moment)
        self.assertEqual(caught.exception.detail, "deadline:range")
        self.assertEqual(egress.calls, [])

    def test_response_aggregate_budget_includes_headers(self) -> None:
        transport, egress = self.transport(
            pin=support.verified_pin(max_response_bytes=256),
            result=(200, {"x-pad-1": "A" * 150, "x-pad-2": "A" * 150}, b"{}"),
        )
        with self.assertRaises(ResponseTooLarge) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)
        self.assertEqual(len(egress.calls), 1)

    def test_response_header_count_is_bounded(self) -> None:
        headers = {f"x-h-{index}": "v" for index in range(MAX_RESPONSE_HEADERS + 1)}
        transport, _ = self.transport(result=(200, headers, b"{}"))
        with self.assertRaises(ProtocolViolation) as caught:
            transport.send(support.broker_request())
        self.assertIn("headers:count", caught.exception.detail)

    def test_response_body_over_limit_is_rejected(self) -> None:
        transport, _ = self.transport(
            pin=support.verified_pin(max_response_bytes=4), result=(200, {}, b"12345")
        )
        with self.assertRaises(ResponseTooLarge) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)

    def test_oversized_egress_bytearray_is_rejected_before_copying(self) -> None:
        class UncopyableBody(bytearray):
            def __len__(self) -> int:
                return 1

            def __bytes__(self) -> bytes:
                raise AssertionError("oversized response must not be copied")

        transport, _ = self.transport(
            pin=support.verified_pin(max_response_bytes=4),
            result=(200, {}, UncopyableBody(b"12345")),
        )
        with self.assertRaises(ResponseTooLarge) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)
        self.assertEqual(caught.exception.detail, "response.size")

    def test_egress_bytearray_is_copied_and_counts_toward_aggregate_budget(self) -> None:
        body = bytearray(b"{}")
        result = (200, {"x-test": "value"}, body)
        size = response_size(BrokerResponse(200, result[1], b"{}"))
        transport, _ = self.transport(pin=support.verified_pin(max_response_bytes=size), result=result)
        response = transport.send(support.broker_request())
        self.assertIs(type(response.body), bytes)
        self.assertEqual(response.body, b"{}")

        transport, _ = self.transport(
            pin=support.verified_pin(max_response_bytes=size - 1), result=result
        )
        with self.assertRaises(ResponseTooLarge):
            transport.send(support.broker_request())

    def test_redirects_are_refused(self) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                transport, egress = self.transport(
                    result=(status, {"location": "https://evil.test.invalid/x"}, b"")
                )
                with self.assertRaises(RedirectRefused) as caught:
                    transport.send(support.broker_request())
                self.assertIs(caught.exception.reason, ReasonCode.REDIRECT_REFUSED)
                self.assertEqual(len(egress.calls), 1)

    def test_timeout_signals_are_billed_ambiguous(self) -> None:
        transport, _ = self.transport(result=TransportTimeout())
        with self.assertRaises(TransportTimeout) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.POSSIBLY_BILLED_TIMEOUT)

    def test_builtin_timeout_is_converted(self) -> None:
        transport, _ = self.transport(result=TimeoutError("slow"))
        with self.assertRaises(TransportTimeout) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.POSSIBLY_BILLED_TIMEOUT)

    def test_provider_error_from_egress_is_preserved(self) -> None:
        transport, _ = self.transport(result=DeadlineExceeded("egress.deadline"))
        with self.assertRaises(DeadlineExceeded) as caught:
            transport.send(support.broker_request())
        self.assertIn("egress.deadline", caught.exception.detail)

    def test_egress_provider_error_details_are_redacted(self) -> None:
        canary = support.CANARY_API_KEY
        cases = (
            (ProviderError(ReasonCode.RESPONSE_TOO_LARGE, canary), ResponseTooLarge, "egress.error"),
            (DeadlineExceeded(canary), DeadlineExceeded, "egress.deadline"),
            (TransportTimeout(canary), TransportTimeout, "egress.timeout"),
        )
        for injected, expected_type, detail in cases:
            with self.subTest(reason=injected.reason):
                transport, egress = self.transport(result=injected)
                with self.assertRaises(ProviderError) as caught:
                    transport.send(support.broker_request())
                error = caught.exception
                self.assertNotIn(canary, str(error))
                self.assertNotIn(canary, repr(error.to_dict()))
                self.assertIsInstance(error, expected_type)
                self.assertIsNot(error, injected)
                self.assertIsNone(error.__context__)
                self.assertEqual(error.to_dict(), {"reason": injected.reason.value, "detail": detail})
                self.assertEqual(len(egress.calls), 1)

    def test_unknown_egress_exception_is_protocol_violation(self) -> None:
        transport, _ = self.transport(result=RuntimeError("boom"))
        with self.assertRaises(ProtocolViolation) as caught:
            transport.send(support.broker_request())
        self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)

    def test_malformed_egress_results_are_protocol_violations(self) -> None:
        for result in (
            (200, {}),
            ("200", {}, b""),
            (600, {}, b""),
            (200, "headers", b""),
            (200, {}, "body"),
            (200, {"authorization": "canary"}, b""),
        ):
            with self.subTest(result=result):
                transport, _ = self.transport(result=result)
                with self.assertRaises(ProtocolViolation):
                    transport.send(support.broker_request())

    def test_transport_rejects_bad_egress_object(self) -> None:
        with self.assertRaises(ConfigInvalid):
            BrokerTransport(support.verified_pin(), object())  # type: ignore[arg-type]

    def test_transport_repr_is_metadata_only(self) -> None:
        transport, _ = self.transport()
        self.assertEqual(repr(transport), "BrokerTransport(origins=1)")


class SizeHelperTests(unittest.TestCase):
    def test_request_size_counts_session_header(self) -> None:
        base = request_size(support.broker_request())
        longer = request_size(
            support.broker_request(session=SessionId("a" * 64))
        )
        self.assertGreater(longer, base)

    def test_response_size_counts_headers(self) -> None:
        small = response_size(BrokerResponse(status=200, headers={}, body=b"{}"))
        large = response_size(
            BrokerResponse(status=200, headers={"x-h": "A" * 100}, body=b"{}")
        )
        self.assertEqual(large - small, len("x-h") + 100 + 4)


class MockTransportTests(unittest.TestCase):
    def test_records_requests_deadlines_and_replays_outcomes(self) -> None:
        first = support.response(500)
        second = support.response(200, body=b"{}")
        transport = MockTransport([first, second])
        deadline = support.FIXED_NOW + timedelta(seconds=5)
        self.assertEqual(transport.send(support.broker_request(), deadline=deadline), first)
        self.assertEqual(transport.send(support.broker_request()), second)
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(transport.deadlines, [deadline, None])

    def test_raises_scripted_exceptions(self) -> None:
        transport = MockTransport([TransportTimeout()])
        with self.assertRaises(TransportTimeout):
            transport.send(support.broker_request())

    def test_exhaustion_is_protocol_violation(self) -> None:
        transport = MockTransport([])
        with self.assertRaises(ProtocolViolation) as caught:
            transport.send(support.broker_request())
        self.assertIn("mock.exhausted", caught.exception.detail)

    def test_repr_is_sanitized(self) -> None:
        transport = MockTransport([support.response(200)])
        self.assertEqual(repr(transport), "MockTransport(remaining=1, seen=0)")


if __name__ == "__main__":
    unittest.main()
