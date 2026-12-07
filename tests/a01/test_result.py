"""Strict task-result parsing tests (test_result.py)."""

from __future__ import annotations

import json
import unittest

from agent_loop.providers.opencode_go import (
    MAX_FILES_CHANGED,
    MAX_SUMMARY_CHARS,
    ConfigInvalid,
    JsonRejected,
    ProtocolViolation,
    ReasonCode,
    SessionId,
    TaskResult,
    TaskStatus,
    strict_load_object,
)

from . import support

SESSION = SessionId(support.SESSION_VALUE)


def result_bytes(**overrides: object) -> bytes:
    return support.json_bytes(support.result_object(**overrides))


class TaskResultPositiveTests(unittest.TestCase):
    def test_parses_valid_result(self) -> None:
        result = TaskResult.parse(result_bytes(), SESSION)
        self.assertIsInstance(result, TaskResult)
        self.assertIs(result.status, TaskStatus.COMPLETED)
        self.assertEqual(result.summary, "did the canary work")
        self.assertEqual(result.files_changed, ("src/agent_loop/providers/opencode_go/errors.py",))
        self.assertEqual(result.model, support.MODEL)
        self.assertEqual(result.session_id, support.SESSION_VALUE)
        self.assertEqual(result.usage.get("five_hour").remaining, 10)  # type: ignore[union-attr]

    def test_accepts_all_terminal_statuses(self) -> None:
        for status, enum in (
            ("completed", TaskStatus.COMPLETED),
            ("failed", TaskStatus.FAILED),
            ("blocked", TaskStatus.BLOCKED),
        ):
            with self.subTest(status=status):
                result = TaskResult.parse(result_bytes(status=status), SESSION)
                self.assertIs(result.status, enum)

    def test_accepts_empty_files_and_summary(self) -> None:
        result = TaskResult.parse(result_bytes(files_changed=[], summary=""), SESSION)
        self.assertEqual(result.files_changed, ())
        self.assertEqual(result.summary, "")

    def test_accepts_nested_posix_paths_and_unicode_summary(self) -> None:
        result = TaskResult.parse(
            result_bytes(files_changed=["src/a/b.py", "docs/read me.md"], summary="café — ok"),
            SESSION,
        )
        self.assertEqual(result.files_changed, ("src/a/b.py", "docs/read me.md"))
        self.assertEqual(result.summary, "café — ok")

    def test_accepts_session_as_plain_string(self) -> None:
        result = TaskResult.parse(result_bytes(), support.SESSION_VALUE)
        self.assertEqual(result.session_id, support.SESSION_VALUE)

    def test_from_object_matches_parse(self) -> None:
        payload = support.result_object()
        self.assertEqual(
            TaskResult.from_object(payload, expected_session=SESSION),
            TaskResult.parse(support.json_bytes(payload), SESSION),
        )

    def test_repr_is_metadata_only(self) -> None:
        result = TaskResult.parse(
            result_bytes(
                summary="canary-summary-text",
                files_changed=["src/agent_loop/providers/opencode_go/errors.py"],
            ),
            SESSION,
        )
        rendered = repr(result)
        self.assertIn("status=completed", rendered)
        self.assertIn("summary_chars=", rendered)
        self.assertIn("files_changed=1", rendered)
        self.assertNotIn("canary-summary-text", rendered)
        self.assertNotIn(support.SESSION_VALUE, rendered)
        self.assertNotIn("errors.py", rendered)

    def test_secret_inside_accepted_field_is_not_exposed_by_repr(self) -> None:
        # The adapter cannot know an arbitrary provider-side secret, but an
        # accepted summary must at least never leak through repr.
        result = TaskResult.parse(
            result_bytes(summary=f"provider echoed {support.CANARY_API_KEY}"), SESSION
        )
        self.assertIn(support.CANARY_API_KEY, result.summary)
        self.assertNotIn(support.CANARY_API_KEY, repr(result))

    def test_repr_does_not_expose_model_value(self) -> None:
        canary = "canary-model-material-0001"
        result = TaskResult.parse(result_bytes(model=canary), SESSION)
        self.assertEqual(result.model, canary)
        rendered = repr(result)
        self.assertIn("model_chars=", rendered)
        self.assertNotIn(canary, rendered)


class TaskResultNegativeTests(unittest.TestCase):
    def assert_violation(self, payload: object, fragment: str | None = None) -> None:
        with self.assertRaises(ProtocolViolation) as caught:
            TaskResult.parse(payload, SESSION)  # type: ignore[arg-type]
        self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)
        if fragment is not None:
            self.assertIn(fragment, caught.exception.detail)

    def test_rejects_duplicate_keys(self) -> None:
        text = json.dumps(support.result_object())
        needle = '"summary": "did the canary work"'
        self.assertIn(needle, text)
        self.assert_violation(text.replace(needle, needle + ", " + needle), "duplicate")

    def test_rejects_unknown_field(self) -> None:
        self.assert_violation(result_bytes(extra="value"), "fields")
        self.assert_violation(result_bytes(**{"api_key": support.CANARY_API_KEY}), "fields")

    def test_rejects_missing_field(self) -> None:
        for field in ("status", "summary", "files_changed", "usage", "model", "session_id"):
            with self.subTest(field=field):
                payload = support.result_object()
                del payload[field]
                self.assert_violation(support.json_bytes(payload), "fields")

    def test_rejects_bad_status(self) -> None:
        for status in ("done", "COMPLETED", "", 200, None, True):
            with self.subTest(status=status):
                self.assert_violation(result_bytes(status=status))

    def test_rejects_bad_summary(self) -> None:
        for summary in (
            "x" * (MAX_SUMMARY_CHARS + 1),
            "line\nbreak",
            "null\x00byte",
            "bell\x07char",
            42,
            None,
        ):
            with self.subTest(summary=repr(summary)):
                self.assert_violation(result_bytes(summary=summary), "summary")

    def test_accepts_summary_at_limit(self) -> None:
        result = TaskResult.parse(result_bytes(summary="x" * MAX_SUMMARY_CHARS), SESSION)
        self.assertEqual(len(result.summary), MAX_SUMMARY_CHARS)

    def test_rejects_unsafe_files_changed_paths(self) -> None:
        cases = [
            ["/etc/passwd"],
            ["C:/windows/system32"],
            ["../escape.py"],
            ["src/../../escape.py"],
            ["src\\windows.py"],
            ["trailing-space.py "],
            [" leading-space.py"],
            [""],
            ["."],
            ["src/./file.py"],
            ["src//file.py"],
            ["src/dir/"],
        ]
        for files in cases:
            with self.subTest(files=files):
                self.assert_violation(result_bytes(files_changed=files), "files_changed")

    def test_rejects_bad_files_changed_shapes(self) -> None:
        for files in (
            "src/a.py",
            [42],
            [None],
            ["x" * 401],
            [f"file-{index}.py" for index in range(MAX_FILES_CHANGED + 1)],
            ["src/a.py", "src/a.py"],
            {"src/a.py": 1},
        ):
            with self.subTest(files=repr(files)):
                self.assert_violation(result_bytes(files_changed=files), "files_changed")

    def test_rejects_bad_model(self) -> None:
        for model in ("", 42, None, "bad\nmodel", "m" * 257):
            with self.subTest(model=repr(model)):
                self.assert_violation(result_bytes(model=model), "model")

    def test_rejects_session_mismatch(self) -> None:
        payload = support.result_object(session_id="different-session-0001")
        self.assert_violation(support.json_bytes(payload), "session.mismatch")

    def test_rejects_malformed_session_id(self) -> None:
        for session in ("short", "has space in it", 42, None):
            with self.subTest(session=session):
                self.assert_violation(result_bytes(session_id=session), "session_id")

    def test_rejects_invalid_usage(self) -> None:
        cases = [
            {"windows": []},
            {"windows": "nope"},
            [support.window()],
            support.usage_object([support.window("hourly")]),
            support.usage_object([support.window("five_hour", 10, 100, "2026-12-07T13:00:00")]),
            "usage",
        ]
        for usage in cases:
            with self.subTest(usage=usage):
                self.assert_violation(result_bytes(usage=usage), "usage")

    def test_rejects_non_object_and_malformed_json(self) -> None:
        self.assert_violation("[]", "object_required")
        self.assert_violation("not json", "syntax")
        self.assert_violation(b"\xff\xfe", "encoding")
        self.assert_violation(b"\xef\xbb\xbf" + result_bytes(), "bom")
        self.assert_violation(json.dumps(support.result_object(summary=float("nan"))), "non_finite")

    def test_rejects_excessive_json_depth(self) -> None:
        deep = "[" * 40 + "]" * 40
        with self.assertRaises(ProtocolViolation) as caught:
            TaskResult.parse('{"usage": ' + deep + "}", SESSION)
        self.assertIn("depth", caught.exception.detail)

    def test_rejects_overflowing_reset_timestamp(self) -> None:
        payload = result_bytes(
            usage=support.usage_object(
                [support.window("five_hour", 1, 2, "9999-12-31T23:59:59-23:59")]
            )
        )
        with self.assertRaises(ProtocolViolation) as caught:
            TaskResult.parse(payload, SESSION)
        self.assertIn("reset_at", caught.exception.detail)

    def test_rejects_oversized_payload(self) -> None:
        with self.assertRaises(ProtocolViolation) as caught:
            TaskResult.parse(result_bytes(), SESSION, max_bytes=16)
        self.assertIn("too_large", caught.exception.detail)

    def test_rejects_bad_expected_session(self) -> None:
        with self.assertRaises(ConfigInvalid):
            TaskResult.parse(result_bytes(), "short")  # type: ignore[arg-type]

    def test_direct_construction_is_validated(self) -> None:
        with self.assertRaises(ConfigInvalid):
            TaskResult(
                status="done",  # type: ignore[arg-type]
                summary="ok",
                files_changed=(),
                usage=support.usage_snapshot(),
                model=support.MODEL,
                session_id=support.SESSION_VALUE,
            )


class ValidateFieldsWithoutUsageTests(unittest.TestCase):
    def test_returns_model_for_valid_non_usage_fields(self) -> None:
        obj = support.missing_usage_result_object()
        self.assertEqual(
            TaskResult.validate_fields_without_usage(obj, expected_session=SESSION),
            support.MODEL,
        )

    def test_rejects_invalid_non_usage_fields(self) -> None:
        cases = [
            {"status": "done"},
            {"summary": "line\nbreak"},
            {"files_changed": ["/etc/passwd"]},
            {"model": ""},
            {"session_id": "different-session-0001"},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                obj = support.missing_usage_result_object(**overrides)
                with self.assertRaises(ProtocolViolation):
                    TaskResult.validate_fields_without_usage(obj, expected_session=SESSION)

    def test_rejects_wrong_key_set(self) -> None:
        obj = support.missing_usage_result_object()
        obj["extra"] = "value"
        with self.assertRaises(ProtocolViolation) as caught:
            TaskResult.validate_fields_without_usage(obj, expected_session=SESSION)
        self.assertIn("fields", caught.exception.detail)


class StrictJsonLoaderTests(unittest.TestCase):
    def test_rejects_oversized_bytearray_before_copying(self) -> None:
        class NoCopyBytearray(bytearray):
            def __bytes__(self) -> bytes:
                raise AssertionError("oversized bytearray copied")

        with self.assertRaises(JsonRejected) as caught:
            strict_load_object(NoCopyBytearray(b"{} "), max_bytes=2)
        self.assertEqual(caught.exception.detail, "json.too_large")

    def test_rejects_oversized_string_before_encoding(self) -> None:
        class NoEncodeString(str):
            def encode(self, *args, **kwargs) -> bytes:
                raise AssertionError("oversized string encoded")

        with self.assertRaises(JsonRejected) as caught:
            strict_load_object(NoEncodeString("{} "), max_bytes=2)
        self.assertEqual(caught.exception.detail, "json.too_large")

    def test_string_byte_limit_counts_multibyte_utf8(self) -> None:
        payload = '{"x":"é"}'
        with self.assertRaises(JsonRejected) as caught:
            strict_load_object(payload, max_bytes=len(payload))
        self.assertEqual(caught.exception.detail, "json.too_large")
        exact_size = len(payload.encode("utf-8"))
        self.assertEqual(strict_load_object(payload, max_bytes=exact_size), {"x": "é"})

    def test_rejects_exponent_overflow_floats(self) -> None:
        for text in ('{"x": 1e309}', '{"x": -1e309}', '{"x": 1E400}', '{"x": 1e999}'):
            with self.subTest(text=text):
                with self.assertRaises(JsonRejected) as caught:
                    strict_load_object(text, max_bytes=1024)
                self.assertEqual(caught.exception.detail, "json.non_finite")

    def test_rejects_literal_nan_and_infinity(self) -> None:
        for text in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.subTest(text=text):
                with self.assertRaises(JsonRejected) as caught:
                    strict_load_object(text, max_bytes=1024)
                self.assertEqual(caught.exception.detail, "json.non_finite")

    def test_accepts_finite_floats(self) -> None:
        data = strict_load_object('{"x": 1e308, "y": 1e-300}', max_bytes=1024)
        self.assertEqual(data["x"], 1e308)
        self.assertEqual(data["y"], 1e-300)


if __name__ == "__main__":
    unittest.main()
