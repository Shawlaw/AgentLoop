"""Egress tests: TLS enforcement, policy-bound client, framing and deadlines."""

from __future__ import annotations

import json
import ssl
import threading
import time
import unittest
from unittest import mock

import http.client

import agent_loop.broker.egress as egress_module
from agent_loop.broker import (
    BrokerPolicy,
    BrokerReason,
    EgressConfig,
    HttpEgressClient,
    LoopbackMockTransport,
    Refused,
    RouteRule,
    TLSConnectionTransport,
    TransportAttestation,
    is_redirect,
    validate_target,
)
from tests.a04.support import (
    MockProviderServer,
    RawResponseServer,
    make_policy,
)


class _StepClock:
    """Monotonic clock advanced explicitly by the fake transport/response."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _HeaderHolder:
    def __init__(self) -> None:
        self.defects: list[object] = []


class _FakeResponse:
    def __init__(
        self,
        *,
        status: int = 200,
        headers: tuple[tuple[str, str], ...] = (),
        chunks: tuple[bytes, ...] = (b'{"ok":true}',),
        clock: _StepClock | None = None,
        advance_per_read: float = 0.0,
    ) -> None:
        self.status = status
        self.headers = _HeaderHolder()
        self.msg = self.headers
        self.fp: object | None = None
        self._headers = list(headers) if headers else [("content-type", "application/json")]
        body_length = sum(len(chunk) for chunk in chunks)
        if not any(name == "content-length" for name, _ in self._headers) and not any(
            name == "transfer-encoding" for name, _ in self._headers
        ):
            self._headers.append(("content-length", str(body_length)))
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

    def read1(self, amount: int | None = None) -> bytes:
        return self.read(amount)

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
        self.sock = None
        self.connected = False

    def connect(self) -> None:
        self.connected = True

    def request(self, method: str, path: str, body: bytes | None = None, headers: object = None) -> None:
        if self.error is not None:
            raise self.error
        self.requests.append({"method": method, "path": path, "body": body, "headers": headers})

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


class _OfflineHTTPConnection(http.client.HTTPConnection):
    """Exercise stdlib request and auto-open behavior with an in-memory socket."""

    def __init__(self, *, close_before_request: bool = False) -> None:
        super().__init__("provider.invalid")
        self.close_before_request = close_before_request
        self.connect_attempts = 0
        self.request_attempts = 0
        self.sent: list[bytes] = []

    def connect(self) -> None:
        self.connect_attempts += 1
        self.sock = mock.Mock()
        self.sock.sendall.side_effect = self.sent.append

    def request(self, *args, **kwargs) -> None:
        self.request_attempts += 1
        if self.close_before_request:
            self.close()
        super().request(*args, **kwargs)

    def getresponse(self) -> _FakeResponse:
        return _FakeResponse()


class _FakeFactory:
    """Connection factory that records opens (never touches a socket)."""

    def __init__(self, connection: _FakeConnection | None = None) -> None:
        self.connection = connection or _FakeConnection()
        self.calls: list[tuple[str, int, float]] = []

    def __call__(
        self,
        host: str,
        port: int,
        timeout: float,
        cancellation: object,
    ) -> _FakeConnection:
        self.calls.append((host, port, timeout))
        register = getattr(cancellation, "register", None)
        if callable(register):
            register(self.connection)
        return self.connection


def _refusal(callable_, *args: object, **kwargs: object) -> BrokerReason:
    try:
        callable_(*args, **kwargs)
    except Refused as exc:
        return exc.reason
    raise AssertionError("expected a Refused")


def _mock_client(policy: BrokerPolicy, factory: _FakeFactory, clock: _StepClock | None = None):
    return HttpEgressClient.for_mock(
        policy,
        transport=LoopbackMockTransport(connection_factory=factory),
        monotonic=clock,
    )


class _SpyHTTPSConnection:
    """Replacement for http.client.HTTPSConnection capturing the TLS context."""

    last_context: ssl.SSLContext | None = None
    instances: list["_SpyHTTPSConnection"] = []

    def __init__(self, host: str, port: int | None = None, timeout: float | None = None, context=None) -> None:
        _SpyHTTPSConnection.last_context = context
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self.connected = False
        self.closed = False
        self._response = _FakeResponse()
        _SpyHTTPSConnection.instances.append(self)

    def connect(self) -> None:
        self.connected = True

    def request(self, *args: object, **kwargs: object) -> None:
        return

    def getresponse(self) -> _FakeResponse:
        return self._response

    def close(self) -> None:
        self.closed = True


class TransportConfigurationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy()

    def test_config_is_derived_from_policy(self) -> None:
        config = EgressConfig.from_policy(self.policy)
        self.assertEqual(config.timeout_s, self.policy.request_timeout_s)
        self.assertEqual(config.max_response_bytes, self.policy.max_response_bytes)
        self.assertTrue(config.tls_verify)

    def test_production_client_is_tls_only(self) -> None:
        client = HttpEgressClient(self.policy)
        self.assertEqual(client.mode(), "tls")
        self.assertEqual(client.config(), EgressConfig.from_policy(self.policy))
        with self.assertRaises(TypeError):
            HttpEgressClient(  # type: ignore[call-arg]
                self.policy, transport=LoopbackMockTransport(port=8080)
            )

    def test_environment_key_logging_is_disabled(self) -> None:
        import os
        import tempfile

        for name in ("SSLKEYLOGFILE",):
            previous = os.environ.get(name)
            os.environ[name] = os.path.join(tempfile.gettempdir(), "a04-keylog.txt")
            try:
                transport = TLSConnectionTransport()
            finally:
                if previous is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = previous
        self.assertFalse(transport.ssl_snapshot()["key_logging"])
        self.assertIsNone(transport._context.keylog_filename)  # noqa: SLF001

    def test_key_logging_change_after_construction_is_refused(self) -> None:
        import os
        import tempfile

        transport = TLSConnectionTransport()
        snapshot = transport.ssl_snapshot()
        self.assertFalse(snapshot["key_logging"])
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as directory:
            transport._context.keylog_filename = os.path.join(directory, "keys.log")  # noqa: SLF001
            try:
                with mock.patch.object(
                    http.client, "HTTPSConnection", side_effect=AssertionError("TLS connection attempted")
                ) as constructor:
                    reason = _refusal(
                        transport.open, "provider.invalid", 443, 5.0, egress_module._Cancellation()
                    )
                    constructor.assert_not_called()
            finally:
                transport._context.keylog_filename = None  # noqa: SLF001
        self.assertEqual(reason, BrokerReason.POLICY_INVALID)

    def test_tls_context_verification_is_forced(self) -> None:
        snapshot = TLSConnectionTransport().ssl_snapshot()
        self.assertEqual(snapshot["verify_mode"], int(ssl.CERT_REQUIRED))
        self.assertTrue(snapshot["check_hostname"])

    def test_permissive_context_is_refused(self) -> None:
        def permissive() -> ssl.SSLContext:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context

        original = egress_module._new_client_context
        egress_module._new_client_context = permissive  # type: ignore[assignment]
        try:
            with self.assertRaises(Refused) as caught:
                TLSConnectionTransport()
        finally:
            egress_module._new_client_context = original  # type: ignore[assignment]
        self.assertEqual(caught.exception.reason, BrokerReason.POLICY_INVALID)

    def test_production_client_attests_verified_owned_tls(self) -> None:
        client = HttpEgressClient(self.policy)
        attestation = client.transport_attestation()
        self.assertEqual(
            attestation, TransportAttestation(mode="tls", tls_verified=True, context_owned=True)
        )
        self.assertEqual(client.mode(), "tls")

    def test_mock_client_attests_non_tls(self) -> None:
        client = HttpEgressClient.for_mock(
            self.policy, transport=LoopbackMockTransport(port=8080)
        )
        attestation = client.transport_attestation()
        self.assertEqual(
            attestation, TransportAttestation(mode="mock", tls_verified=False, context_owned=False)
        )

    def test_tls_transport_has_no_external_context_factory(self) -> None:
        with self.assertRaises(TypeError):
            TLSConnectionTransport(context_factory=lambda: ssl.create_default_context())  # type: ignore[call-arg]
        snapshot = TLSConnectionTransport().ssl_snapshot()
        self.assertFalse(
            any(isinstance(value, ssl.SSLContext) for value in snapshot.values())
        )

    def test_retained_context_alias_cannot_weaken_verification(self) -> None:
        captured: list[ssl.SSLContext] = []
        original = egress_module._new_client_context

        def capture() -> ssl.SSLContext:
            context = original()
            captured.append(context)
            return context

        egress_module._new_client_context = capture  # type: ignore[assignment]
        try:
            transport = TLSConnectionTransport()
        finally:
            egress_module._new_client_context = original  # type: ignore[assignment]
        self.assertEqual(len(captured), 1)
        # An external alias to the internally created context exists here only
        # because the test replaced the stdlib factory; weakening it through that
        # alias must not weaken the next connection.
        captured[0].check_hostname = False
        self.assertEqual(
            _refusal(
                transport.open,
                "provider.invalid",
                443,
                5.0,
                egress_module._Cancellation(),
            ),
            BrokerReason.POLICY_INVALID,
        )

    def test_connection_receives_the_verifying_context(self) -> None:
        original = http.client.HTTPSConnection
        http.client.HTTPSConnection = _SpyHTTPSConnection  # type: ignore[assignment]
        try:
            _SpyHTTPSConnection.instances.clear()
            transport = TLSConnectionTransport()
            transport.open("provider.invalid", 443, 5.0, egress_module._Cancellation())
        finally:
            http.client.HTTPSConnection = original  # type: ignore[assignment]
        context = _SpyHTTPSConnection.last_context
        assert context is not None
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        connection = _SpyHTTPSConnection.instances[0]
        self.assertTrue(connection.connected)
        self.assertFalse(connection.auto_open)
        self.assertIs(connection.response_class, egress_module._FinalHTTPResponse)

    def test_open_rechecks_verification(self) -> None:
        transport = TLSConnectionTransport()
        transport._context.check_hostname = False  # type: ignore[attr-defined]
        reason = _refusal(
            transport.open, "provider.invalid", 443, 5.0, egress_module._Cancellation()
        )
        self.assertEqual(reason, BrokerReason.POLICY_INVALID)

    def test_mock_construction_path_is_explicit(self) -> None:
        with self.assertRaises(TypeError):
            HttpEgressClient.for_mock(self.policy, transport=object())  # type: ignore[arg-type]

    def test_loopback_mock_transport_pins_its_endpoint(self) -> None:
        transport = LoopbackMockTransport(port=5000)
        reason = _refusal(
            transport.open, "127.0.0.1", 5001, 5.0, egress_module._Cancellation()
        )
        self.assertEqual(reason, BrokerReason.LOOPBACK_MISMATCH)
        reason = _refusal(
            transport.open, "10.0.0.1", 5000, 5.0, egress_module._Cancellation()
        )
        self.assertEqual(reason, BrokerReason.LOOPBACK_MISMATCH)
        with self.assertRaises(ValueError):
            LoopbackMockTransport(port=0)
        with self.assertRaises(ValueError):
            LoopbackMockTransport(port=True)  # type: ignore[arg-type]

    def test_policy_rejects_disabled_tls(self) -> None:
        self.assertEqual(
            _refusal(make_policy(tls_verify=False).validate), BrokerReason.POLICY_INVALID
        )


class ClientPolicyEnforcementTests(unittest.TestCase):
    """The exported client enforces its own policy before opening anything."""

    def setUp(self) -> None:
        self.policy = make_policy(allowed_origins=frozenset({"https://provider.invalid"}))
        self.factory = _FakeFactory()
        self.fake_connection = self.factory.connection
        self.client = _mock_client(self.policy, self.factory)

    def test_allowed_request_opens_and_returns(self) -> None:
        response = self.client.send(
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        self.assertEqual(len(self.factory.calls), 1)

    def test_origin_route_method_path_are_enforced_without_opening(self) -> None:
        cases = (
            ("https://evil.invalid", "POST", "/v1/chat/completions"),
            ("https://provider.invalid", "DELETE", "/v1/chat/completions"),
            ("https://provider.invalid", "POST", "/v1/secrets"),
            ("https://provider.invalid", "POST", "/v1/%2e%2e/secrets"),
        )
        for origin, method, path in cases:
            with self.subTest(origin=origin, method=method, path=path):
                _refusal(self.client.send, origin, method, path, {}, b"{}")
        self.assertFalse(self.factory.calls)

    def test_request_byte_ceiling_is_enforced_without_opening(self) -> None:
        body = b'{"model":"a04-model","pad":"' + b"x" * self.policy.max_request_bytes + b'"}'
        reason = _refusal(
            self.client.send,
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {},
            body,
        )
        self.assertEqual(reason, BrokerReason.REQUEST_TOO_LARGE)
        self.assertFalse(self.factory.calls)

    def test_header_grammar_is_enforced_without_opening(self) -> None:
        reason = _refusal(
            self.client.send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {"accept": "value\r\nInjected: 1"},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HEADER_INVALID)
        self.assertFalse(self.factory.calls)

    def test_transport_owned_headers_are_rejected_without_opening(self) -> None:
        for name in ("host", "content-length", "transfer-encoding", "connection"):
            with self.subTest(header=name):
                reason = _refusal(
                    self.client.send,
                    "https://provider.invalid",
                    "GET",
                    "/v1/models",
                    {name: "attacker"},
                    b"",
                )
                self.assertEqual(reason, BrokerReason.HEADER_INVALID)
        self.assertFalse(self.factory.calls)

    def test_case_insensitive_duplicate_headers_are_rejected(self) -> None:
        reason = _refusal(
            self.client.send,
            "https://provider.invalid",
            "GET",
            "/v1/models",
            {"accept": "a", "Accept": "b"},
            b"",
        )
        self.assertEqual(reason, BrokerReason.HEADER_INVALID)
        self.assertFalse(self.factory.calls)

    def test_caller_headers_cannot_override_the_derived_authority_or_framing(self) -> None:
        response = self.client.send(
            "https://provider.invalid",
            "POST",
            "/v1/chat/completions",
            {"content-type": "application/json"},
            b'{"model":"a04-model"}',
        )
        self.assertEqual(response.status, 200)
        call = self.fake_connection.requests[0]
        self.assertNotIn("host", call["headers"])
        self.assertNotIn("content-length", call["headers"])
        self.assertNotIn("transfer-encoding", call["headers"])


class ChunkedSingleReadTests(unittest.TestCase):
    """Chunked framing/data/trailers use single reads and the same deadline."""

    def _response_with_stream(self, stream: object) -> _FakeResponse:
        response = _FakeResponse(
            headers=(("transfer-encoding", "chunked"),),
            chunks=(),
        )
        response.fp = stream
        return response

    def _assert_deadline_in_phase(self, prefix: bytes, final_read: bytes, read_size: int) -> None:
        clock = _StepClock()
        timeouts: list[float] = []
        reads: list[tuple[int, bytes]] = []
        remaining_before_read: list[float] = []
        parts = iter([bytes((byte,)) for byte in prefix] + [final_read])
        assert_equal = self.assertEqual

        class _Socket:
            def settimeout(self, timeout: float) -> None:
                timeouts.append(timeout)

        class _Stream:
            def read1(self, size: int) -> bytes:
                assert_equal(len(timeouts), len(reads) + 1)
                remaining_before_read.append(105.0 - clock())
                data = next(parts)
                reads.append((size, data))
                if len(reads) == len(prefix):
                    clock.now = 104.9995
                else:
                    clock.advance(0.25)
                return data

        connection = _FakeConnection(self._response_with_stream(_Stream()))
        connection.sock = _Socket()
        client = _mock_client(
            make_policy(request_timeout_s=5), _FakeFactory(connection), clock
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertEqual(b"".join(data for _, data in reads), prefix + final_read)
        self.assertEqual(reads[-1], (read_size, final_read))
        self.assertEqual(timeouts, remaining_before_read)

    def test_incremental_chunk_size_cannot_outlive_the_deadline(self) -> None:
        self._assert_deadline_in_phase(b"2\r", b"\n", 1)

    def test_incremental_chunk_data_cannot_outlive_the_deadline(self) -> None:
        self._assert_deadline_in_phase(b"3\r\n{", b"}", 2)

    def test_incremental_chunk_terminator_cannot_outlive_the_deadline(self) -> None:
        self._assert_deadline_in_phase(b"2\r\n{}\r", b"\n", 1)

    def test_incremental_trailer_cannot_outlive_the_deadline(self) -> None:
        self._assert_deadline_in_phase(b"2\r\n{}\r\n0\r\nX-", b"A", 1)


class RedirectClassTests(unittest.TestCase):
    def test_boundaries(self) -> None:
        for status in (300, 301, 302, 303, 304, 307, 308, 399):
            self.assertTrue(is_redirect(status), status)
        for status in (299, 400, 100, True, "300"):
            self.assertFalse(is_redirect(status), status)

    def test_whole_class_refused(self) -> None:
        policy = make_policy()
        for status in (300, 304, 399):
            with self.subTest(status=status):
                factory = _FakeFactory(_FakeConnection(_FakeResponse(status=status, headers=(("content-length", "0"),))))
                client = _mock_client(policy, factory)
                reason = _refusal(
                    client.send, "https://provider.invalid", "GET", "/v1/models", {}, b""
                )
                self.assertEqual(reason, BrokerReason.REDIRECT_NOT_ALLOWED)


class ProviderFramingTests(unittest.TestCase):
    """Framing is validated against raw bytes written by a loopback server."""

    def _client(self, port: int) -> HttpEgressClient:
        policy = make_policy(
            allowed_origins=frozenset({f"https://127.0.0.1:{port}"}),
            allowed_routes=(RouteRule("POST", "/v1/chat/completions"),),
        )
        return HttpEgressClient.for_mock(
            policy, transport=LoopbackMockTransport(port=port)
        )

    def _exchange(self, payload: bytes) -> BrokerReason:
        server = RawResponseServer(payload).start()
        self.addCleanup(server.stop)
        client = self._client(server.port)
        return _refusal(
            client.send,
            f"https://127.0.0.1:{server.port}",
            "POST",
            "/v1/chat/completions",
            {},
            b"{}",
        )

    @staticmethod
    def _raw(headers: list[tuple[str, str]], body: bytes, status: str = "HTTP/1.1 200 OK") -> bytes:
        head = status + "\r\n" + "".join(f"{name}: {value}\r\n" for name, value in headers) + "\r\n"
        return head.encode("ascii") + body

    def test_valid_response_is_accepted(self) -> None:
        body = b'{"ok":true}'
        server = RawResponseServer(
            self._raw([("Content-Type", "application/json"), ("Content-Length", str(len(body)))], body)
        ).start()
        self.addCleanup(server.stop)
        response = self._client(server.port).send(
            f"https://127.0.0.1:{server.port}", "POST", "/v1/chat/completions", {}, b"{}"
        )
        self.assertEqual(response.body, body)

    def test_duplicate_content_length_refused(self) -> None:
        body = b'{"ok":true}'
        reason = self._exchange(
            self._raw(
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))),
                    ("Content-Length", str(len(body))),
                ],
                body,
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_conflicting_content_length_and_transfer_encoding_refused(self) -> None:
        body = b'{"ok":true}'
        reason = self._exchange(
            self._raw(
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))),
                    ("Transfer-Encoding", "chunked"),
                ],
                body,
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_unsupported_transfer_encoding_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "gzip")],
                b'{"ok":true}',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_invalid_content_length_refused(self) -> None:
        for raw_value in ("+5", "5.0", "0x10", "abc", "007"):
            with self.subTest(value=raw_value):
                reason = self._exchange(
                    self._raw(
                        [("Content-Type", "application/json"), ("Content-Length", raw_value)],
                        b'{"ok":true}',
                    )
                )
                self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_premature_eof_refused(self) -> None:
        reason = self._exchange(
            self._raw([("Content-Type", "application/json"), ("Content-Length", "100")], b'{"ok":true}')
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_missing_framing_refused(self) -> None:
        reason = self._exchange(self._raw([("Content-Type", "application/json")], b'{"ok":true}'))
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_informational_response_cannot_hide_malformed_headers(self) -> None:
        final = self._raw([("Content-Length", "2")], b"{}")
        for interim in (
            b"HTTP/1.1 100 Continue\r\nMalformed header line\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n",
        ):
            with self.subTest(interim=interim):
                self.assertEqual(self._exchange(interim + final), BrokerReason.RESPONSE_INVALID)

    def test_malformed_provider_header_line_refused(self) -> None:
        body = b'{"ok":true}'
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"BrokenProviderHeader\r\n"
            + b"Content-Type: application/json\r\n\r\n"
            + body
        )
        reason = self._exchange(payload)
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_transfer_encoding_with_whitespace_refused(self) -> None:
        chunked = b'b\r\n{"ok":true}\r\n0\r\n\r\n'
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked ")],
                chunked,
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_truncated_chunk_terminator_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                b'b\r\n{"ok":true}',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_missing_trailer_blank_line_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                b'b\r\n{"ok":true}\r\n0\r\n',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_forbidden_trailer_field_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                b'b\r\n{"ok":true}\r\n0\r\nContent-Length: 3\r\n\r\n',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_malformed_trailer_field_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                b'b\r\n{"ok":true}\r\n0\r\nBrokenTrailerField\r\n\r\n',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_chunk_extension_refused(self) -> None:
        reason = self._exchange(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                b'b;ext=1\r\n{"ok":true}\r\n0\r\n\r\n',
            )
        )
        self.assertEqual(reason, BrokerReason.RESPONSE_INVALID)

    def test_chunk_trailer_header_accepted(self) -> None:
        server = RawResponseServer(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "Chunked")],
                b'b\r\n{"ok":true}\r\n0\r\nX-A: 1\r\n\r\n',
            )
        ).start()
        self.addCleanup(server.stop)
        response = self._client(server.port).send(
            f"https://127.0.0.1:{server.port}", "POST", "/v1/chat/completions", {}, b"{}"
        )
        self.assertEqual(json.loads(response.body), {"ok": True})

    def test_chunked_response_is_accepted(self) -> None:
        chunked = b'b\r\n{"ok":true}\r\n0\r\n\r\n'
        server = RawResponseServer(
            self._raw(
                [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")],
                chunked,
            )
        ).start()
        self.addCleanup(server.stop)
        response = self._client(server.port).send(
            f"https://127.0.0.1:{server.port}", "POST", "/v1/chat/completions", {}, b"{}"
        )
        self.assertEqual(json.loads(response.body), {"ok": True})


class DeadlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy(request_timeout_s=5, max_response_bytes=1 << 20)

    def test_incremental_progress_cannot_outlive_the_deadline(self) -> None:
        clock = _StepClock()
        response = _FakeResponse(
            headers=(("content-length", "128"),),
            chunks=(b"a" * 32, b"b" * 32, b"c" * 32, b"d" * 32),
            clock=clock,
            advance_per_read=3.0,
        )
        connection = _FakeConnection(response)
        client = _mock_client(self.policy, _FakeFactory(connection), clock)
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_deadline_is_checked_after_the_final_read(self) -> None:
        clock = _StepClock()
        response = _FakeResponse(
            headers=(("content-length", "2"),),
            chunks=(b"{}",),
            clock=clock,
            advance_per_read=10.0,
        )
        connection = _FakeConnection(response)
        client = _mock_client(self.policy, _FakeFactory(connection), clock)
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)

    def test_connect_timeout_maps_to_timeout(self) -> None:
        clock = _StepClock()
        connection = _FakeConnection()

        class _SlowTransport(LoopbackMockTransport):
            def open(self, host: str, port: int, timeout: float, cancellation: object) -> object:
                clock.advance(10.0)  # connect consumed the whole budget
                return connection

        transport = _SlowTransport(connection_factory=lambda h, p, t: connection)
        client = HttpEgressClient.for_mock(self.policy, transport=transport, monotonic=clock)
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_overlapping_sends_cancel_only_their_own_request(self) -> None:
        gates = {"short": threading.Event(), "long": threading.Event()}
        connections: dict[str, _FakeConnection] = {}
        entered = {"short": threading.Event(), "long": threading.Event()}

        class _GatedConnection(_FakeConnection):
            def __init__(self, key: str) -> None:
                super().__init__()
                self.key = key

            def getresponse(self) -> _FakeResponse:
                entered[self.key].set()
                gates[self.key].wait(10)
                return self.response

        def factory(host: str, port: int, timeout: float, cancellation: object) -> _FakeConnection:
            # The short-lived client has a 1s policy budget; the long one 5s.
            key = "short" if timeout <= 2.0 else "long"
            connection = _GatedConnection(key)
            connections[key] = connection
            register = getattr(cancellation, "register", None)
            if callable(register):
                register(connection)
            return connection

        transport = LoopbackMockTransport(connection_factory=factory)
        short_client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=1), transport=transport
        )
        long_client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=5), transport=transport
        )
        outcome: dict[str, object] = {}

        def short_send() -> None:
            try:
                short_client.send("https://provider.invalid", "GET", "/v1/models", {}, b"")
                outcome["short"] = "ok"
            except Refused as exc:
                outcome["short"] = exc.reason

        def long_send() -> None:
            try:
                long_client.send("https://provider.invalid", "GET", "/v1/models", {}, b"")
                outcome["long"] = "ok"
            except Refused as exc:
                outcome["long"] = exc.reason

        short_thread = threading.Thread(target=short_send, name="a04-short-send")
        long_thread = threading.Thread(target=long_send, name="a04-long-send")
        short_thread.start()
        long_thread.start()
        self.assertTrue(entered["short"].wait(5))
        self.assertTrue(entered["long"].wait(5))
        short_thread.join(timeout=5)
        self.assertFalse(short_thread.is_alive())
        self.assertEqual(outcome.get("short"), BrokerReason.TIMEOUT)
        # The long request's connection must still be open: the short request's
        # cancellation may only close its own registered connection.
        self.assertFalse(connections["long"].closed)
        gates["long"].set()
        long_thread.join(timeout=5)
        self.assertEqual(outcome.get("long"), "ok")
        gates["short"].set()

    def test_connection_published_after_timeout_is_disposed(self) -> None:
        release = threading.Event()
        connection = _FakeConnection()
        disposed = threading.Event()

        class _LateTransport(LoopbackMockTransport):
            def open(self, host: str, port: int, timeout: float, cancellation: object) -> object:
                register = getattr(cancellation, "register", None)
                if callable(register):
                    register(connection)
                release.wait(10)
                return connection

        class _CloseSpy(_FakeConnection):
            def close(self) -> None:
                disposed.set()
                super().close()

        connection = _CloseSpy()  # type: ignore[assignment]
        transport = _LateTransport(connection_factory=lambda h, p, t, c: connection)
        client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=1), transport=transport
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        release.set()
        self.assertTrue(disposed.wait(5), "late connection was not disposed")
        self.assertTrue(connection.closed)

    def test_connection_published_after_timeout_without_registration_is_disposed(self) -> None:
        release = threading.Event()
        connection = _FakeConnection()

        class _LateTransport(LoopbackMockTransport):
            def open(self, host: str, port: int, timeout: float, cancellation: object) -> object:
                # Deliberately does not register: the worker must still dispose
                # of the value it publishes after the caller timed out.
                release.wait(10)
                return connection

        transport = _LateTransport(connection_factory=lambda h, p, t, c: connection)
        client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=1), transport=transport
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        release.set()
        deadline = time.monotonic() + 5
        while not connection.closed and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(connection.closed, "late unregistered connection was not disposed")

    def test_watchdog_disposes_results_published_before_cancellation(self) -> None:
        for phase in ("open", "getresponse"):
            with self.subTest(phase=phase):
                entered = threading.Event()
                release = threading.Event()
                result = mock.Mock()
                cancellation = egress_module._Cancellation()
                if phase == "getresponse":
                    cancellation.register(_FakeConnection())

                def operation() -> object:
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("watchdog did not release the operation")
                    return result

                class _PhaseThread(threading.Thread):
                    def join(self, timeout: float | None = None) -> None:
                        if not entered.wait(5):
                            raise AssertionError("worker never entered the operation")

                    def is_alive(self) -> bool:
                        # The watchdog sees a pending worker, then the worker
                        # publishes before the watchdog runs its timeout branch.
                        pending = super().is_alive()
                        release.set()
                        super().join(5)
                        if super().is_alive():
                            raise AssertionError("worker never finished publishing")
                        return pending

                with mock.patch.object(egress_module.threading, "Thread", _PhaseThread):
                    self.assertEqual(
                        _refusal(
                            egress_module._call_with_deadline,
                            operation,
                            egress_module._Deadline(_StepClock(), 5),
                            cancellation,
                        ),
                        BrokerReason.TIMEOUT,
                    )
                result.close.assert_called_once_with()

    def test_write_worker_released_after_cancellation_cannot_request(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        phases: list[threading.Thread] = []
        connection = _OfflineHTTPConnection()
        connection.connect()

        class _PhaseThread(threading.Thread):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                self.is_write_phase = len(phases) == 1
                phases.append(self)

            def run(self) -> None:
                if self.is_write_phase:
                    entered.set()
                    if not release.wait(5):
                        return
                super().run()

            def join(self, timeout: float | None = None) -> None:
                if self.is_write_phase and not release.is_set():
                    if not entered.wait(5):
                        raise AssertionError("write worker never reached its gate")
                    return  # Model the watchdog's join expiring.
                super().join(timeout)

        client = _mock_client(self.policy, _FakeFactory(connection), _StepClock())
        try:
            with mock.patch.object(egress_module.threading, "Thread", _PhaseThread):
                reason = _refusal(
                    client.send, "https://provider.invalid", "GET", "/v1/models",
                    {"authorization": "Bearer synthetic"}, b"",
                )
            self.assertEqual(reason, BrokerReason.TIMEOUT)
            self.assertIsNone(connection.sock)
        finally:
            release.set()
            for worker in phases:
                worker.join(5)
        self.assertFalse(phases[1].is_alive())
        self.assertEqual(connection.request_attempts, 0)
        self.assertEqual(connection.connect_attempts, 1)
        self.assertEqual(connection.sent, [])

    def test_cleared_socket_cannot_implicitly_reconnect_during_request(self) -> None:
        connection = _OfflineHTTPConnection(close_before_request=True)
        connection.connect()
        client = _mock_client(self.policy, _FakeFactory(connection))
        reason = _refusal(
            client.send, "https://provider.invalid", "GET", "/v1/models",
            {"authorization": "Bearer synthetic"}, b"",
        )
        self.assertEqual(reason, BrokerReason.TRANSPORT_ERROR)
        self.assertEqual(connection.request_attempts, 1)
        self.assertEqual(connection.connect_attempts, 1)
        self.assertEqual(connection.sent, [])

    def test_pending_connect_phase_times_out_and_cleans_up(self) -> None:
        release = threading.Event()
        connection = _FakeConnection()

        class _BlockingOpenTransport(LoopbackMockTransport):
            def open(self, host: str, port: int, timeout: float, cancellation: object) -> object:
                register = getattr(cancellation, "register", None)
                if callable(register):
                    register(connection)
                release.wait(10)
                return connection

        transport = _BlockingOpenTransport(connection_factory=lambda h, p, t: connection)
        client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=1), transport=transport
        )
        started = time.monotonic()
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        elapsed = time.monotonic() - started
        release.set()
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertLess(elapsed, 3.0)
        self.assertTrue(connection.closed)

    def test_pending_header_phase_times_out_and_cancels(self) -> None:
        release = threading.Event()

        class _BlockingResponseConnection(_FakeConnection):
            def getresponse(self) -> _FakeResponse:
                release.wait(10)
                return self.response

        connection = _BlockingResponseConnection()
        transport = LoopbackMockTransport(
            connection_factory=lambda h, p, t, c: connection
        )
        client = HttpEgressClient.for_mock(
            make_policy(request_timeout_s=1), transport=transport
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        release.set()
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_body_reads_are_checked_before_the_next_read(self) -> None:
        clock = _StepClock()

        class _StrictDeadlineResponse(_FakeResponse):
            """Raises if the client attempts another read after the deadline."""

            def __init__(self) -> None:
                super().__init__(
                    headers=(("content-length", "64"),),
                    chunks=(b"a" * 32, b"b" * 32, b"c" * 32),
                )

            def read(self, amount: int | None = None) -> bytes:
                if clock.now >= 105.0:
                    raise AssertionError("read attempted after the deadline")
                clock.advance(3.0)
                return super().read(amount)

        connection = _FakeConnection(_StrictDeadlineResponse())
        client = _mock_client(
            make_policy(request_timeout_s=5), _FakeFactory(connection), clock
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_final_empty_read_alone_crosses_the_deadline(self) -> None:
        clock = _StepClock()

        class _ScriptedResponse(_FakeResponse):
            def __init__(self) -> None:
                super().__init__(headers=(("content-length", "11"),), chunks=())
                self.calls = 0

            def read(self, amount: int | None = None) -> bytes:
                self.calls += 1
                if self.calls == 1:
                    clock.advance(1.0)
                    return b'{"ok":true}'
                clock.advance(10.0)
                return b""

        connection = _FakeConnection(_ScriptedResponse())
        client = _mock_client(
            make_policy(request_timeout_s=5), _FakeFactory(connection), clock
        )
        reason = _refusal(client.send, "https://provider.invalid", "GET", "/v1/models", {}, b"")
        self.assertEqual(reason, BrokerReason.TIMEOUT)
        self.assertTrue(connection.closed)

    def test_open_failures_are_normalised(self) -> None:
        for error, expected in (
            (TimeoutError("slow"), BrokerReason.TIMEOUT),
            (OSError("refused"), BrokerReason.TRANSPORT_ERROR),
            (ssl.SSLError("bad certificate"), BrokerReason.TRANSPORT_ERROR),
        ):
            with self.subTest(error=type(error).__name__):
                def failing_open(
                    host: str, port: int, timeout: float, cancellation: object, error=error
                ) -> object:
                    raise error

                client = HttpEgressClient.for_mock(
                    self.policy, transport=LoopbackMockTransport(connection_factory=failing_open)
                )
                reason = _refusal(
                    client.send, "https://provider.invalid", "GET", "/v1/models", {}, b""
                )
                self.assertEqual(reason, expected)

    def test_default_transport_call_boundaries_are_deadline_checked(self) -> None:
        original = http.client.HTTPSConnection

        class _SlowConnectConnection(_SpyHTTPSConnection):
            def __init__(self, *args: object, **kwargs: object) -> None:
                super().__init__(*args, **kwargs)  # type: ignore[arg-type]
                clock.advance(10.0)

        clock = _StepClock()
        http.client.HTTPSConnection = _SlowConnectConnection  # type: ignore[assignment]
        try:
            client = HttpEgressClient(self.policy, monotonic=clock)
            reason = _refusal(
                client.send, "https://provider.invalid", "GET", "/v1/models", {}, b""
            )
        finally:
            http.client.HTTPSConnection = original  # type: ignore[assignment]
        self.assertEqual(reason, BrokerReason.TIMEOUT)


class _FastConnectionFactory:
    """Minimal factory wrapper used when a custom transport is injected."""

    def __init__(self, connection: _FakeConnection) -> None:
        self.connection = connection

    def __call__(self, host: str, port: int, timeout: float) -> _FakeConnection:
        return self.connection


class LoopbackProviderTests(unittest.TestCase):
    ROUTES = (
        RouteRule("GET", "/v1/models"),
        RouteRule("POST", "/v1/chat/completions"),
        RouteRule("POST", "/v1/redirect"),
        RouteRule("POST", "/v1/oversized"),
    )

    def setUp(self) -> None:
        self.provider = MockProviderServer(max_response_bytes=1024).start()
        self.addCleanup(self.provider.stop)
        self.policy = make_policy(
            allowed_origins=frozenset({self.provider.origin}),
            allowed_routes=self.ROUTES,
            max_response_bytes=1024,
        )
        self.client = HttpEgressClient.for_mock(
            self.policy, transport=LoopbackMockTransport(port=self.provider.port)
        )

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


class ValidateTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy(allowed_origins=frozenset({"https://provider.invalid"}))
        self.origin = "https://provider.invalid"

    def test_allowed_target_returns_canonical_values(self) -> None:
        target = validate_target(self.policy, self.origin, "POST", "/v1/chat/completions")
        self.assertEqual(target.rule, RouteRule("POST", "/v1/chat/completions"))
        self.assertEqual(target.origin, self.origin)
        self.assertEqual(target.path, "/v1/chat/completions")

    def test_caller_facing_refusals(self) -> None:
        cases = {
            BrokerReason.ORIGIN_NOT_ALLOWED: ("https://evil.invalid", "POST", "/v1/chat/completions"),
            BrokerReason.HTTPS_REQUIRED: ("http://provider.invalid", "POST", "/v1/chat/completions"),
            BrokerReason.METHOD_NOT_ALLOWED: (self.origin, "DELETE", "/v1/models"),
            BrokerReason.ROUTE_NOT_ALLOWED: (self.origin, "POST", "/v1/secrets"),
            BrokerReason.PATH_INVALID: (self.origin, "GET", "/v1/%2e%2e/secrets"),
        }
        for expected, (origin, method, path) in cases.items():
            with self.subTest(reason=expected):
                self.assertEqual(
                    _refusal(validate_target, self.policy, origin, method, path), expected
                )

    def test_ambiguous_paths_rejected(self) -> None:
        for path in (
            "",
            "v1/models",
            "/v1/models?x=1",
            "/v1/../etc",
            "/v1//models",
            "/v1/models/",
            "/v1/chat%2Fcompletions",
            "/v1/chat\\completions",
            "/v1/chat\x00",
            "/v1/моdels",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    _refusal(validate_target, self.policy, self.origin, "GET", path),
                    BrokerReason.PATH_INVALID,
                )

    def test_wildcard_route_is_matched(self) -> None:
        policy = make_policy(
            allowed_routes=(
                RouteRule("GET", "/v1/tasks/*/status"),
                RouteRule("POST", "/v1/chat/completions"),
            )
        )
        target = validate_target(policy, self.origin, "GET", "/v1/tasks/42/status")
        self.assertEqual(target.rule.path_pattern, "/v1/tasks/*/status")

    def test_validate_target_requires_policy(self) -> None:
        with self.assertRaises(TypeError):
            validate_target(object(), self.origin, "GET", "/v1/models")  # type: ignore[arg-type]


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
