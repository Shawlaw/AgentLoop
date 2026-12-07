"""Session id generation and canonical request header tests (test_session.py)."""

from __future__ import annotations

import re
import unittest

from agent_loop.providers.opencode_go import (
    SESSION_HEADER,
    SESSION_ID_MAX_CHARS,
    SESSION_ID_MIN_CHARS,
    ConfigInvalid,
    HeaderForbidden,
    ReasonCode,
    SessionId,
    build_headers,
    default_session_factory,
)

from . import support

SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


class SessionIdTests(unittest.TestCase):
    def test_default_factory_generates_valid_sessions(self) -> None:
        factory = default_session_factory()
        for _ in range(5):
            session = factory()
            self.assertIsInstance(session, SessionId)
            self.assertRegex(session.value, SESSION_RE)
            self.assertGreaterEqual(len(session.value), SESSION_ID_MIN_CHARS)
            self.assertLessEqual(len(session.value), SESSION_ID_MAX_CHARS)

    def test_injected_factory_is_deterministic(self) -> None:
        factory = support.deterministic_session_factory()
        self.assertEqual(factory(), factory())
        self.assertEqual(factory().value, support.SESSION_VALUE)

    def test_accepts_boundary_lengths(self) -> None:
        self.assertEqual(SessionId("a" * SESSION_ID_MIN_CHARS).value, "a" * 16)
        self.assertEqual(SessionId("a" * SESSION_ID_MAX_CHARS).value, "a" * 128)
        self.assertEqual(SessionId("A-z_09" * 3).value, "A-z_09" * 3)

    def test_rejects_invalid_session_formats(self) -> None:
        for bad in (
            "",
            "a" * 15,
            "a" * 129,
            "has space in session",
            "session!",
            "session/with/slash",
            "session.with.dot",
            "sessión-ñ",
            None,
            42,
            b"bytes",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigInvalid):
                    SessionId(bad)  # type: ignore[arg-type]

    def test_coerce_accepts_str_and_instance(self) -> None:
        session = SessionId(support.SESSION_VALUE)
        self.assertIs(SessionId.coerce(session), session)
        self.assertEqual(SessionId.coerce(support.SESSION_VALUE), session)
        with self.assertRaises(ConfigInvalid):
            SessionId.coerce(42)  # type: ignore[arg-type]


class HeaderTests(unittest.TestCase):
    def test_build_headers_has_canonical_fields(self) -> None:
        headers = build_headers(SessionId(support.SESSION_VALUE), "agent-loop-test/1")
        self.assertEqual(
            headers,
            {
                "content-type": "application/json",
                SESSION_HEADER: support.SESSION_VALUE,
                "user-agent": "agent-loop-test/1",
            },
        )

    def test_build_headers_accepts_plain_str_session(self) -> None:
        headers = build_headers(support.SESSION_VALUE)
        self.assertEqual(headers[SESSION_HEADER], support.SESSION_VALUE)

    def test_extra_headers_are_merged(self) -> None:
        headers = build_headers(
            support.SESSION_VALUE, "agent-loop-test/1", {"x-trace-id": "trace-1"}
        )
        self.assertEqual(headers["x-trace-id"], "trace-1")

    def test_caller_cannot_override_session_header(self) -> None:
        for name in (SESSION_HEADER, SESSION_HEADER.upper(), "X-OpenCode-Session"):
            with self.subTest(name=name):
                with self.assertRaises(HeaderForbidden) as caught:
                    build_headers(
                        support.SESSION_VALUE,
                        "agent-loop-test/1",
                        {name: "attacker-controlled-session"},
                    )
                self.assertIs(caught.exception.reason, ReasonCode.HEADER_FORBIDDEN)

    def test_caller_cannot_inject_credentials_or_transport_headers(self) -> None:
        for name in ("authorization", "proxy-authorization", "cookie", "content-length", "host"):
            with self.subTest(name=name):
                with self.assertRaises(HeaderForbidden):
                    build_headers(
                        support.SESSION_VALUE, "agent-loop-test/1", {name: "canary-value"}
                    )

    def test_rejects_credential_shaped_extra_header_names(self) -> None:
        for name in ("X-API-Key", "api-key", "X-Auth-Token"):
            with self.subTest(name=name):
                with self.assertRaises(HeaderForbidden) as caught:
                    build_headers(support.SESSION_VALUE, extra_headers={name: support.CANARY_API_KEY})
                self.assertIs(caught.exception.reason, ReasonCode.HEADER_FORBIDDEN)
                self.assertEqual(caught.exception.detail, "header.credential")

    def test_rejects_case_insensitive_duplicate_extra_headers(self) -> None:
        extra = {"X-Trace-Id": "first", "x-trace-id": "second"}
        with self.assertRaises(ConfigInvalid) as caught:
            build_headers(support.SESSION_VALUE, extra_headers=extra)
        self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
        self.assertEqual(caught.exception.detail, "headers:duplicate")

    def test_rejects_overlong_extra_header_name_before_normalization(self) -> None:
        class UnnormalizableName(str):
            def lower(self) -> str:
                raise AssertionError("header name must be bounded before lower()")

        extra = {UnnormalizableName("X" * 129): "value"}
        with self.assertRaises(ConfigInvalid) as caught:
            build_headers(support.SESSION_VALUE, extra_headers=extra)
        self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
        self.assertEqual(caught.exception.detail, "header:name_length")

    def test_rejects_malformed_extra_header_names(self) -> None:
        for name in ("bad header", "header:name", "", "héader"):
            with self.subTest(name=name):
                with self.assertRaises(ConfigInvalid):
                    build_headers(
                        support.SESSION_VALUE, "agent-loop-test/1", {name: "value"}
                    )

    def test_rejects_control_characters_in_header_values(self) -> None:
        for value in ("line\nbreak", "null\x00byte", "tab\tchar", "café"):
            with self.subTest(value=value):
                with self.assertRaises(ConfigInvalid):
                    build_headers(
                        support.SESSION_VALUE, "agent-loop-test/1", {"x-trace-id": value}
                    )

    def test_rejects_bad_user_agents(self) -> None:
        for ua in ("", "bad\x00agent", "x" * 257, None, 42):
            with self.subTest(ua=ua):
                with self.assertRaises(ConfigInvalid):
                    build_headers(support.SESSION_VALUE, ua)  # type: ignore[arg-type]

    def test_rejects_non_mapping_extra_headers(self) -> None:
        for extra in ([("x-a", "b")], "x-a: b", 42):
            with self.subTest(extra=extra):
                with self.assertRaises(ConfigInvalid):
                    build_headers(
                        support.SESSION_VALUE, "agent-loop-test/1", extra  # type: ignore[arg-type]
                    )

    def test_rejects_too_many_extra_headers(self) -> None:
        extra = {f"x-extra-{index}": "v" for index in range(17)}
        with self.assertRaises(ConfigInvalid):
            build_headers(support.SESSION_VALUE, "agent-loop-test/1", extra)

    def test_returned_headers_are_independent(self) -> None:
        first = build_headers(support.SESSION_VALUE, "agent-loop-test/1")
        first["x-mutated"] = "yes"
        second = build_headers(support.SESSION_VALUE, "agent-loop-test/1")
        self.assertNotIn("x-mutated", second)

    def test_input_extra_headers_are_not_mutated(self) -> None:
        extra = {"X-Trace-Id": "trace-1"}
        headers = build_headers(support.SESSION_VALUE, "agent-loop-test/1", extra)
        self.assertEqual(extra, {"X-Trace-Id": "trace-1"})
        self.assertEqual(headers["x-trace-id"], "trace-1")


if __name__ == "__main__":
    unittest.main()
