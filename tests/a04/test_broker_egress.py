"""Egress tests: TLS enforcement, policy-derived budget, deadline, refusals."""

from __future__ import annotations

import json
import ssl
import unittest

from agent_loop.broker import (
    BrokerPolicy,
    BrokerReason,
    EgressConfig,
    HttpEgressClient,
    LoopbackPlaintextTransport,
    Refused,
    RouteRule,
    TLSConnectionTransport,
    is_redirect,
    validate_target,
)
from tests.a04.support import MockProviderServer, make_policy


class _StepClock:
    """Monotonic clock advanced explicitly by the fake transport/response."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeResponse:
    def __init__(
        self,
        *,
        status: int = 200,
        headers: tuple[tuple[str, str], ...] = (("content-type", "application/json"),),
        chunks: tuple[bytes, ...] = (b'{"ok":true}',),
        clock: _StepClock | None = None,
        advance_per_read: float = 0.0,
    ) -> None:
        self.status = status
        self._headers = headers
        self._chunks = list(chunks)
        self._clock = clock
        self._advance = advance_per_read

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def getheader(self, name: str, default: object = None) -> object:
        for header_name, value in self._headers:
            if header_name.lower() == name.lower():
                return value
        return default

    def read(self, amount: int | None = None) -> bytes:
        if self._clock is not None:
            self._clock.advance(self._advance)
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if amount is not None and len(chunk) > amount:
            self._chunks.insert(0, chunk[amount:])
            return chunk[:amount]
        return chunk


class _FakeConnection:
    def __init__(self, response: _FakeResponse | None = None, error: Exception | None = None) -> None:
        self.response = response or _FakeResponse()
        self.error = error
        self.requests: list[dict[str, object]] = []
        self.closed = False

    def request(self, method: str, path: str, body: bytes | None = None, headers: object = None) -> None:
        if self.error is not None:
            raise self.error
        self.requests.append({"method": method, "path": path, "body": body, "headers": headers})

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


class _FakeTransport:
    """Injected transport that records targets and never opens a socket."""

    def __init__(self, connection: _FakeConnection | None = None) -> None:
        self.connection = connection or _FakeConnection()
        self.targets: list[tuple[str, int, float]] = []

    def open(self, host: str, port: int, timeout: float) -> object:
        self.targets.append((host, port, timeout))
        return self.connection


def _refusal(callable_, *args: object, **kwargs: object) -> BrokerReason:
    try:
        callable_(*args, **kwargs)
    except Refused as exc:
        return exc.reason
    raise AssertionError("expected a Refused")


class TransportConfigurationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy()

    def test_config_is_derived_from_policy(self) -> None:
        config = EgressConfig.from_policy(self.policy)
        self.assertEqual(config.timeout_s, self.policy.request_timeout_s)
        self.assertEqual(config.max_response_bytes, self.policy.max_response_bytes)
        self.assertTrue(config.tls_verify)

    def test_client_exposes_policy_derived_config(self) -> None:
        client = HttpEgressClient(self.policy, transport=_FakeTransport())
        self.assertEqual(client.config(), EgressConfig.from_policy(self.policy))

    def test_tls_transport_always_verifies(self) -> None:
        context = TLSConnectionTransport().tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_client_requires_a_policy(self) -> None:
        with self.assertRaises(TypeError):
            HttpEgressClient(object())  # type: ignore[arg-type]

    def test_policy_rejects_disabled_tls(self) -> None:
        policy = make_policy(tls_verify=False)
        self.assertEqual(_refusal(policy.validate), BrokerReason.POLICY_INVALID)

    def test_loopback_transport_rejects_non_loopback_host(self) -> None:
        with self.assertRaises(ValueError):
            LoopbackPlaintextTransport(host="10.0.0.1", port=8080)
        with self.assertRaises(ValueError):
            LoopbackPlaintextTransport(port=0)
        with self.assertRaises(ValueError):
            LoopbackPlaintextTransport(port=True)  # type: ignore[arg-type]

    def test_loopback_transport_refuses_other_endpoints(self) -> None:
        transport = LoopbackPlaintextTransport(port=5000)
        reason = _refusal(transport.open, "127.0.0.1", 5001, 5.0)
        self.assertEqual(reason, BrokerReason.LOOPBACK_MISMATCH)
        reason = _refusal(transport.open, "10.0.0.1", 5000, 5.0)
        self.assertEqual(reason, BrokerReason.LOOPBACK_MISMATCH)


class ValidateTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy(allowed_origins=frozenset({"https://provider.invalid"}))
        self.origin = "https://provider.invalid"

    def test_allowed_post_returns_validated_target(self) -> None:
        target = validate_target(self.policy, self.origin, "POST", "/v1/chat/completions")
        self.assertEqual(target.rule, RouteRule("POST", "/v1/chat/completions"))
        self.assertEqual(target.origin, self.origin)
        self.assertEqual(target.path, "/v1/chat/completions")

    def test_origin_outside_allowlist_rejected(self) -> None:
        reason = _refusal(
            validate_target, self.policy, "https://evil.invalid", "POST", "/v1/chat/completions"
        )
        self.assertEqual(reason, BrokerReason.ORIGIN_NOT_ALLOWED)

    def test_plain_http_origin_rejected(self) -> None:
        reason = _refusal(
            validate_target, self.policy, "http://provider.invalid", "POST", "/v1/chat/completions"
        )
        self.assertEqual(reason, BrokerReason.HTTPS_REQUIRED)

    def test_disallowed_method_rejected(self) -> None:
        reason = _refusal(validate_target, self.policy, self.origin, "DELETE", "/v1/models")
        self.assertEqual(reason, BrokerReason.METHOD_NOT_ALLOWED)

    def test_wrong_method_for_known_path_rejected(self) -> None:
        reason = _refusal(validate_target, self.policy, self.origin, "GET", "/v1/chat/completions")
        self.assertEqual(reason, BrokerReason.METHOD_NOT_ALLOWED)

    def test_unknown_path_rejected(self) -> None:
        reason = _refusal(validate_target, self.policy, self.origin, "POST", "/v1/secrets")
        self.assertEqual(reason, BrokerReason.ROUTE_NOT_ALLOWED)

    def test_ambiguous_paths_rejected(self) -> None:
        for path in (
            "",
            "v1/models",
            "/v1/models?x=1",
            "/v1/../etc",
            "/v1//models",
            "/v1/models/",
            "/v1/%2e%2e/secrets",
            "/v1/chat%2Fcompletions",
            "/v1/chat%5Ccompletions",
            "/v1/chat%00",
            "/v1/models\x00",
            "/v1/моdels",
        ):
            with self.subTest(path=path):
                reason = _refusal(validate_target, self.policy, self.origin, "GET", path)
                self.assertEqual(reason, BrokerReason.PATH_INVALID)

    def test_overlong_path_rejected(self) -> None:
        reason = _refusal(validate_target, self.policy, self.origin, "GET", "/" + "a" * 600)
        self.assertEqual(reason, BrokerReason.PATH_INVALID)

    def test_wildcard_route_is_matched(self) -> None:
        policy = make_policy(
            allowed_routes=(
                RouteRule("GET", "/v1/tasks/*/status"),
                RouteRule("POST", "/v1/chat/completions"),
            )
        )
        target = validate_target(policy, self.origin, "GET", "/v1/tasks/42/status")
        self.assertEqual(target.rule.path_pattern, "/v1/tasks/*/status")
        reason = _refusal(validate_target, policy, self.origin, "GET", "/v1/tasks/42/other")
        self.assertEqual(reason, BrokerReason.ROUTE_NOT_ALLOWED)

    def test_invalid_policy_refused_before_egress(self) -> None:
        broken = BrokerPolicy(
            allowed_origins=frozenset({"http://provider.invalid"}),
            allowed_routes=(RouteRule("POST", "/v1/chat/completions"),),
            model_allowlist=frozenset({"a04-model"}),
            max_requests_per_capability=1,
            max_request_bytes=64,
            max_response_bytes=64,
            request_timeout_s=1,
        )
        reason = _refusal(validate_target, broken, self.origin, "POST", "/v1/chat/completions")
        self.assertEqual(reason, BrokerReason.HTTPS_REQUIRED)

    def test_validate_target_requires_policy(self) -> None:
        with self.assertRaises(TypeError):
            validate_target(object(), self.origin, "GET", "/v1/models")  # type: ignore[arg-type]


class ClientRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy(max_response_bytes=1024)

    def _client(self, transport: _FakeTransport, clock: _StepClock | None = None) -> HttpEgressClient:
        return HttpEgressClient(self.policy, transport=transport, monotonic=clock)

    def test_successful_request_returns_response(self) -> None:
        transport = _FakeTransport()
        response = self._client(transport).send(
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b'{"ok":true}')
        self.assertEqual(transport.targets[0][:2], ("provider.invalid", 443))
        self.assertTrue(transport.connection.closed)

    def test_redirect_class_is_refused(self) -> None:
        for status in (300, 301, 302, 303, 304, 307, 308, 399):
            with self.subTest(status=status):
                transport = _FakeTransport(_FakeConnection(_FakeResponse(status=status)))
                reason = _refusal(
                    self._client(transport).send,
                    "https://provider.invalid",
                    "POST",
                    "/v1/chat/completions",
                    {},
                    b"{}",
                )
                self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)
                self.assertTrue(transport.connection.closed)

    def test_non_redirect_3xx_boundaries(self) -> None:
        self.assertTrue(is_redirect(300))
        self.assertTrue(is_redirect(399))
        self.assertFalse(is_redirect(299))
        self.assertFalse(is_redirect(400))
        self.assertFalse(is_redirect(True))

    def test_oversized_content_length_is_refused(self) -> None:
        connection = _FakeConnection(
            _FakeResponse(headers=(("content-length", "999999"),), chunks=(b"small",))
        )
        reason = _refusal(
            self._client(_FakeTransport(connection)).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)

    def test_oversized_body_is_refused(self) -> None:
        connection = _FakeConnection(_FakeResponse(headers=(), chunks=(b"x" * 4096,)))
        reason = _refusal(
            self._client(_FakeTransport(connection)).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)

    def test_timeout_is_refused(self) -> None:
        connection = _FakeConnection(error=TimeoutError("timed out"))
        reason = _refusal(
            self._client(_FakeTransport(connection)).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_os_error_is_transport_error(self) -> None:
        connection = _FakeConnection(error=OSError("connection refused"))
        reason = _refusal(
            self._client(_FakeTransport(connection)).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TRANSPORT_ERROR)

    def test_tls_error_is_transport_error(self) -> None:
        connection = _FakeConnection(error=ssl.SSLError("bad certificate"))
        reason = _refusal(
            self._client(_FakeTransport(connection)).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TRANSPORT_ERROR)

    def test_header_injection_is_refused_before_transport(self) -> None:
        transport = _FakeTransport()
        reason = _refusal(
            self._client(transport).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {"x-evil": "value\r\nInjected: 1"},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HEADER_INVALID)
        self.assertFalse(transport.targets)

    def test_oversized_header_is_refused_before_transport(self) -> None:
        transport = _FakeTransport()
        reason = _refusal(
            self._client(transport).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {"accept": "a" * 5000},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HEADER_TOO_LARGE)
        self.assertFalse(transport.targets)

    def test_invalid_path_is_refused_before_transport(self) -> None:
        transport = _FakeTransport()
        for path in ("/v1/%2e%2e/secrets", "/v1//models", "/v1/models/"):
            with self.subTest(path=path):
                reason = _refusal(
                    self._client(transport).send,
                    "https://provider.invalid",
                    "GET",
                    path,
                    {},
                    b"",
                )
                self.assertEqual(reason, BrokerReason.PATH_INVALID)
        self.assertFalse(transport.targets)

    def test_non_https_origin_is_refused_before_transport(self) -> None:
        transport = _FakeTransport()
        reason = _refusal(
            self._client(transport).send,
            "http://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HTTPS_REQUIRED)
        self.assertFalse(transport.targets)

    def test_disallowed_method_is_refused_before_transport(self) -> None:
        transport = _FakeTransport()
        reason = _refusal(
            self._client(transport).send,
            "https://provider.invalid",
            "PATCH",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.METHOD_NOT_ALLOWED)
        self.assertFalse(transport.targets)

    def test_invalid_body_type_is_refused(self) -> None:
        transport = _FakeTransport()
        reason = _refusal(
            self._client(transport).send,
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {},
            "body",  # type: ignore[arg-type]
        )
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)


class DeadlineTests(unittest.TestCase):
    """One monotonic deadline covers connect, headers and body consumption."""

    def setUp(self) -> None:
        self.policy = make_policy(request_timeout_s=5, max_response_bytes=1 << 20)

    def test_incremental_progress_cannot_outlive_the_deadline(self) -> None:
        clock = _StepClock()
        response = _FakeResponse(
            headers=(),
            chunks=(b"a" * 32, b"b" * 32, b"c" * 32, b"d" * 32),
            clock=clock,
            advance_per_read=3.0,
        )
        connection = _FakeConnection(response)
        transport = _FakeTransport(connection)
        client = HttpEgressClient(self.policy, transport=transport, monotonic=clock)
        reason = _refusal(
            client.send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_deadline_expiry_during_connect_maps_to_timeout(self) -> None:
        clock = _StepClock()
        connection = _FakeConnection(_FakeResponse())
        transport = _FakeTransport(connection)
        client = HttpEgressClient(self.policy, transport=transport, monotonic=clock)
        original_open = transport.open

        def slow_open(host: str, port: int, timeout: float) -> object:
            clock.advance(10.0)  # connect consumed the whole budget
            return original_open(host, port, timeout)

        transport.open = slow_open  # type: ignore[assignment]
        reason = _refusal(
            client.send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_deadline_is_enforced_while_reading_headers(self) -> None:
        clock = _StepClock()
        response = _FakeResponse(chunks=(b'{"ok":true}',))
        connection = _FakeConnection(response)
        transport = _FakeTransport(connection)
        client = HttpEgressClient(self.policy, transport=transport, monotonic=clock)

        def slow_getresponse() -> _FakeResponse:
            clock.advance(10.0)
            return response

        connection.getresponse = slow_getresponse  # type: ignore[assignment]
        reason = _refusal(
            client.send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TIMEOUT)


class LoopbackProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=1024).start()
        self.addCleanup(self.provider.stop)
        self.policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=(
                RouteRule("GET", "/v1/models"),
                RouteRule("POST", "/v1/chat/completions"),
                RouteRule("POST", "/v1/redirect"),
                RouteRule("POST", "/v1/oversized"),
            ),
            max_response_bytes=1024,
        )
        self.transport = LoopbackPlaintextTransport(port=self.provider.port)
        self.client = HttpEgressClient(self.policy, transport=self.transport)

    def test_get_models_through_loopback(self) -> None:
        response = self.client.send(self.provider.origin, "GET", "/v1/models", {}, b"")
        self.assertEqual(response.status, 200)
        self.assertIn("a04-model", response.body.decode("utf-8"))
        self.assertEqual(self.provider.requests()[0]["method"], "GET")

    def test_post_body_reaches_the_provider(self) -> None:
        response = self.client.send(
            self.provider.origin,
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.body)["model"], "a04-model")
        self.assertEqual(self.provider.requests()[0]["body"], b'{"model":"a04-model"}')

    def test_redirect_from_loopback_provider_is_refused(self) -> None:
        reason = _refusal(
            self.client.send, self.provider.origin, "POST", "/v1/redirect", {}, b"{}"
        )
        self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)

    def test_oversized_loopback_response_is_refused(self) -> None:
        reason = _refusal(
            self.client.send, self.provider.origin, "POST", "/v1/oversized", {}, b"{}"
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
