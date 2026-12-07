"""Broker request/response validation and redirect/size enforcement tests."""

from __future__ import annotations

import unittest
from collections.abc import Mapping

from agent_loop.providers.opencode_go import (
    BrokerRequest,
    BrokerResponse,
    BrokerTransport,
    ConfigInvalid,
    HeaderForbidden,
    LiveExecutionBlocked,
    MockTransport,
    OriginNotAllowed,
    ProtocolViolation,
    ReasonCode,
    RedirectRefused,
    RequestTooLarge,
    ResponseTooLarge,
    TlsRequired,
    TransportTimeout,
    request_size,
)

from . import support


def make_request(**overrides: object) -> BrokerRequest:
    values: dict[str, object] = {
        "origin": support.ORIGIN,
        "method": "POST",
        "path": "/inference",
        "headers": {
            "content-type": "application/json",
            "x-opencode-session": support.SESSION_VALUE,
        },
        "body": b"{}",
    }
    values.update(overrides)
    return BrokerRequest(**values)  # type: ignore[arg-type]


class RecordingEgress:
    """Synthetic broker adapter that records the exact forwarded arguments."""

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
        self.calls.append(
            {"origin": origin, "method": method, "path": path, "headers": dict(headers), "body": body}
        )
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


class BrokerRequestTests(unittest.TestCase):
    def test_valid_request_normalizes_method_and_headers(self) -> None:
        request = make_request(method="post", headers={"Content-Type": "application/json"})
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.headers, {"content-type": "application/json"})
        self.assertIsInstance(make_request(body=bytearray(b"{}")).body, bytes)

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
                    make_request(path=path)

    def test_accepts_percent_encoded_path(self) -> None:
        request = make_request(path="/inference%20v1")
        self.assertEqual(request.path, "/inference%20v1")

    def test_rejects_bad_origins(self) -> None:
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
                    make_request(origin=origin)

    def test_rejects_disallowed_methods(self) -> None:
        for method in ("PUT", "DELETE", "TRACE", "", 42):
            with self.subTest(method=method):
                with self.assertRaises(ConfigInvalid):
                    make_request(method=method)

    def test_rejects_credential_headers(self) -> None:
        for name in ("authorization", "cookie", "set-cookie"):
            with self.subTest(name=name):
                with self.assertRaises(HeaderForbidden):
                    make_request(headers={name: "canary"})

    def test_rejects_malformed_headers(self) -> None:
        for headers in (
            {"bad header": "value"},
            {"x-a": "line\nbreak"},
            {"x-a": "café"},
            {1: "value"},
            {"x-a": 1},
            "x-a: b",
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(ConfigInvalid):
                    make_request(headers=headers)

    def test_rejects_non_bytes_body(self) -> None:
        for body in ("text", 42, None):
            with self.subTest(body=body):
                with self.assertRaises(ConfigInvalid):
                    make_request(body=body)


class BrokerResponseTests(unittest.TestCase):
    def test_normalizes_header_case_and_body_type(self) -> None:
        response = BrokerResponse(
            status=200, headers={"Content-Type": "application/json", "Retry-After": "5"}, body=bytearray(b"x")
        )
        self.assertEqual(response.headers, {"content-type": "application/json", "retry-after": "5"})
        self.assertEqual(response.body, b"x")
        self.assertEqual(response.header("Content-Type"), "application/json")
        self.assertIsNone(response.header("x-absent"))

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


class BrokerTransportTests(unittest.TestCase):
    def transport(self, pin=None, result: object = (200, {}, b"")) -> tuple[BrokerTransport, RecordingEgress]:
        pin = support.verified_pin() if pin is None else pin
        egress = RecordingEgress(result)
        return BrokerTransport(pin, egress), egress

    def test_unverified_pin_blocks_before_egress(self) -> None:
        transport, egress = self.transport(pin=support.unverified_pin())
        with self.assertRaises(LiveExecutionBlocked) as caught:
            transport.send(make_request())
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)
        self.assertEqual(egress.calls, [])

    def test_http_origin_is_rejected(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(TlsRequired) as caught:
            transport.send(make_request(origin="http://broker.test.invalid"))
        self.assertIs(caught.exception.reason, ReasonCode.TLS_REQUIRED)
        self.assertEqual(egress.calls, [])

    def test_non_allowlisted_origin_is_rejected(self) -> None:
        transport, egress = self.transport()
        with self.assertRaises(OriginNotAllowed) as caught:
            transport.send(make_request(origin=support.OTHER_ORIGIN))
        self.assertIs(caught.exception.reason, ReasonCode.ORIGIN_NOT_ALLOWED)
        self.assertEqual(egress.calls, [])

    def test_request_over_limit_is_rejected_before_egress(self) -> None:
        transport, egress = self.transport(pin=support.verified_pin(max_request_bytes=8))
        with self.assertRaises(RequestTooLarge) as caught:
            transport.send(make_request(body=b"x" * 32))
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertEqual(egress.calls, [])

    def test_valid_request_is_forwarded_exactly(self) -> None:
        transport, egress = self.transport(result=(200, {"Content-Type": "application/json"}, b"{}"))
        response = transport.send(make_request())
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers, {"content-type": "application/json"})
        self.assertEqual(response.body, b"{}")
        self.assertEqual(len(egress.calls), 1)
        call = egress.calls[0]
        self.assertEqual(call["origin"], support.ORIGIN)
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["path"], "/inference")
        self.assertEqual(call["body"], b"{}")

    def test_response_over_limit_is_rejected(self) -> None:
        transport, _ = self.transport(pin=support.verified_pin(max_response_bytes=4), result=(200, {}, b"12345"))
        with self.assertRaises(ResponseTooLarge) as caught:
            transport.send(make_request())
        self.assertIs(caught.exception.reason, ReasonCode.RESPONSE_TOO_LARGE)

    def test_redirects_are_refused(self) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                transport, egress = self.transport(
                    result=(status, {"location": "https://evil.test.invalid/x"}, b"")
                )
                with self.assertRaises(RedirectRefused) as caught:
                    transport.send(make_request())
                self.assertIs(caught.exception.reason, ReasonCode.REDIRECT_REFUSED)
                self.assertEqual(len(egress.calls), 1)

    def test_timeout_signals_are_billed_ambiguous(self) -> None:
        transport, _ = self.transport(result=TransportTimeout())
        with self.assertRaises(TransportTimeout) as caught:
            transport.send(make_request())
        self.assertIs(caught.exception.reason, ReasonCode.POSSIBLY_BILLED_TIMEOUT)

    def test_builtin_timeout_is_converted(self) -> None:
        transport, _ = self.transport(result=TimeoutError("slow"))
        with self.assertRaises(TransportTimeout) as caught:
            transport.send(make_request())
        self.assertIs(caught.exception.reason, ReasonCode.POSSIBLY_BILLED_TIMEOUT)

    def test_unknown_egress_exception_is_protocol_violation(self) -> None:
        transport, _ = self.transport(result=RuntimeError("boom"))
        with self.assertRaises(ProtocolViolation) as caught:
            transport.send(make_request())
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
                    transport.send(make_request())

    def test_request_size_grows_with_payload(self) -> None:
        small = request_size(make_request(body=b"{}"))
        large = request_size(make_request(body=b"x" * 512))
        self.assertEqual(large - small, 510)

    def test_transport_rejects_bad_egress_object(self) -> None:
        with self.assertRaises(ConfigInvalid):
            BrokerTransport(support.verified_pin(), object())  # type: ignore[arg-type]


class MockTransportTests(unittest.TestCase):
    def test_records_requests_and_replays_outcomes(self) -> None:
        first = support.response(500)
        second = support.response(200, body=b"{}")
        transport = MockTransport([first, second])
        self.assertEqual(transport.send(make_request()), first)
        self.assertEqual(transport.send(make_request()), second)
        self.assertEqual(len(transport.requests), 2)

    def test_raises_scripted_exceptions(self) -> None:
        transport = MockTransport([TransportTimeout()])
        with self.assertRaises(TransportTimeout):
            transport.send(make_request())

    def test_exhaustion_is_protocol_violation(self) -> None:
        transport = MockTransport([])
        with self.assertRaises(ProtocolViolation) as caught:
            transport.send(make_request())
        self.assertIn("mock.exhausted", caught.exception.detail)

    def test_repr_is_sanitized(self) -> None:
        transport = MockTransport([support.response(200)])
        self.assertEqual(repr(transport), "MockTransport(remaining=1, seen=0)")


if __name__ == "__main__":
    unittest.main()
