"""Egress tests: target validation and the transport refusal paths."""

from __future__ import annotations

import json
import ssl
import unittest

from agent_loop.broker import (
    BrokerReason,
    BrokerPolicy,
    HttpEgressClient,
    Refused,
    RouteRule,
    validate_path,
    validate_target,
)
from tests.a04.support import (
    MockProviderServer,
    loopback_connection,
    make_policy,
)


class _FakeResponse:
    def __init__(
        self,
        status: int = 200,
        headers: tuple[tuple[str, str], ...] = (("content-type", "application/json"),),
        body: bytes = b'{"ok":true}',
    ) -> None:
        self.status = status
        self._headers = headers
        self._body = body

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def getheader(self, name: str, default: object = None) -> object:
        for header_name, value in self._headers:
            if header_name.lower() == name.lower():
                return value
        return default

    def read(self, amount: int | None = None) -> bytes:
        if amount is None:
            return self._body
        return self._body[:amount]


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


def _refusal(callable_, *args: object, **kwargs: object) -> BrokerReason:
    try:
        callable_(*args, **kwargs)
    except Refused as exc:
        return exc.reason
    raise AssertionError("expected a Refused")


class ValidateTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy(allowed_origins=frozenset({"https://provider.invalid"}))
        self.origin = "https://provider.invalid"

    def test_allowed_post_returns_route(self) -> None:
        rule = validate_target(self.policy, self.origin, "POST", "/v1/chat/completions")
        self.assertEqual(rule, RouteRule("POST", "/v1/chat/completions"))

    def test_allowed_get_returns_route(self) -> None:
        rule = validate_target(self.policy, self.origin, "GET", "/v1/models")
        self.assertEqual(rule.method, "GET")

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

    def test_invalid_paths_rejected(self) -> None:
        for path in ("", "v1/models", "/v1/models?x=1", "/v1/../etc", "/v1//models", "/v1/models/"):
            with self.subTest(path=path):
                reason = _refusal(validate_target, self.policy, self.origin, "GET", path)
                self.assertIn(reason, {BrokerReason.PATH_INVALID, BrokerReason.ROUTE_NOT_ALLOWED})

    def test_overlong_path_rejected(self) -> None:
        reason = _refusal(
            validate_target, self.policy, self.origin, "GET", "/" + "a" * 600
        )
        self.assertEqual(reason, BrokerReason.PATH_INVALID)

    def test_wildcard_route_is_matched(self) -> None:
        policy = make_policy(
            allowed_routes=(
                RouteRule("GET", "/v1/tasks/*/status"),
                RouteRule("POST", "/v1/chat/completions"),
            )
        )
        rule = validate_target(policy, self.origin, "GET", "/v1/tasks/42/status")
        self.assertEqual(rule.path_pattern, "/v1/tasks/*/status")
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

    def test_validate_path_returns_path(self) -> None:
        self.assertEqual(validate_path("/v1/models"), "/v1/models")
        reason = _refusal(validate_path, "/v1/models/")
        self.assertEqual(reason, BrokerReason.PATH_INVALID)

    def test_validate_target_requires_policy(self) -> None:
        with self.assertRaises(TypeError):
            validate_target(object(), self.origin, "GET", "/v1/models")  # type: ignore[arg-type]


class ClientRefusalTests(unittest.TestCase):
    def _client(self, connection: _FakeConnection, *, max_response_bytes: int = 1024) -> HttpEgressClient:
        return HttpEgressClient(
            timeout_s=5,
            max_response_bytes=max_response_bytes,
            connection_factory=lambda host, port, timeout: connection,
        )

    def test_successful_request_returns_response(self) -> None:
        connection = _FakeConnection(_FakeResponse())
        response = self._client(connection).send(
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b'{"ok":true}')
        self.assertEqual(connection.requests[0]["method"], "POST")
        self.assertEqual(connection.requests[0]["path"], "/v1/chat/completions")
        self.assertTrue(connection.closed)

    def test_redirect_is_refused_and_connection_closed(self) -> None:
        connection = _FakeConnection(_FakeResponse(status=302))
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {},
            b"{}",
        )
        self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)
        self.assertTrue(connection.closed)

    def test_oversized_content_length_is_refused(self) -> None:
        connection = _FakeConnection(
            _FakeResponse(headers=(("content-length", "999999"),), body=b"small")
        )
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)

    def test_oversized_body_is_refused(self) -> None:
        connection = _FakeConnection(_FakeResponse(headers=(), body=b"x" * 4096))
        reason = _refusal(
            self._client(connection, max_response_bytes=1024).send,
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
            self._client(connection).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_os_error_is_refused_as_transport_error(self) -> None:
        connection = _FakeConnection(error=OSError("connection refused"))
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TRANSPORT_ERROR)

    def test_tls_error_is_refused_as_transport_error(self) -> None:
        connection = _FakeConnection(error=ssl.SSLError("bad certificate"))
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.TRANSPORT_ERROR)

    def test_header_injection_is_refused(self) -> None:
        connection = _FakeConnection()
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {"x-evil": "value\r\nInjected: 1"},
            b"",
        )
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_non_https_origin_is_refused(self) -> None:
        connection = _FakeConnection()
        reason = _refusal(
            self._client(connection).send,
            "http://provider.invalid",
            "GET",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HTTPS_REQUIRED)
        self.assertFalse(connection.requests)

    def test_disallowed_method_is_refused_before_connect(self) -> None:
        connection = _FakeConnection()
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "PATCH",
            "/v1/models",
            {},
            b"",
        )
        self.assertEqual(reason, BrokerReason.METHOD_NOT_ALLOWED)
        self.assertFalse(connection.requests)

    def test_invalid_body_type_is_refused(self) -> None:
        connection = _FakeConnection()
        reason = _refusal(
            self._client(connection).send,
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {},
            "body",  # type: ignore[arg-type]
        )
        self.assertEqual(reason, BrokerReason.REQUEST_INVALID)

    def test_client_validation_of_constructor_arguments(self) -> None:
        with self.assertRaises(ValueError):
            HttpEgressClient(timeout_s=0)
        with self.assertRaises(ValueError):
            HttpEgressClient(timeout_s=1, max_response_bytes=0)
        with self.assertRaises(TypeError):
            HttpEgressClient(timeout_s=1, tls_verify="yes")  # type: ignore[arg-type]


class LoopbackProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=1024).start()
        self.addCleanup(self.provider.stop)

    def _client(self, max_response_bytes: int = 1024) -> HttpEgressClient:
        return HttpEgressClient(
            timeout_s=5,
            max_response_bytes=max_response_bytes,
            connection_factory=loopback_connection,
        )

    def test_get_models_through_loopback(self) -> None:
        client = self._client()
        response = client.send(self.provider.origin, "GET", "/v1/models", {}, b"")
        self.assertEqual(response.status, 200)
        self.assertIn("a04-model", response.body.decode("utf-8"))
        requests = self.provider.requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["method"], "GET")

    def test_post_body_reaches_the_provider(self) -> None:
        client = self._client()
        response = client.send(
            self.provider.origin,
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        sent = json.loads(response.body.decode("utf-8"))
        self.assertEqual(sent["model"], "a04-model")
        requests = self.provider.requests()
        self.assertEqual(requests[0]["body"], b'{"model":"a04-model"}')

    def test_redirect_from_loopback_provider_is_refused(self) -> None:
        reason = _refusal(
            self._client().send,
            self.provider.origin,
            "POST",
            "/v1/redirect",
            {},
            b"{}",
        )
        self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)

    def test_oversized_loopback_response_is_refused(self) -> None:
        reason = _refusal(
            self._client(max_response_bytes=1024).send,
            self.provider.origin,
            "POST",
            "/v1/oversized",
            {},
            b"{}",
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_TOO_LARGE)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
