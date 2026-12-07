"""A02 strict-JSON tests: encoding, duplicate keys, numbers, depth, canonical form."""

from __future__ import annotations

import hashlib
import unittest

from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.strictjson import (
    MAX_DEPTH,
    MAX_INTEGER_DIGITS,
    MAX_NODES,
    canonical_json_bytes,
    loads_strict,
    sha256_hex,
)

from .helpers import expect_reason


class LoadsStrictTest(unittest.TestCase):
    def test_valid_object(self) -> None:
        parsed = loads_strict(b'{"a": 1, "b": [true, false, null], "c": {"d": "e"}}')
        self.assertEqual(parsed, {"a": 1, "b": [True, False, None], "c": {"d": "e"}})

    def test_utf8_multibyte(self) -> None:
        parsed = loads_strict('{"title": "合成任务"}'.encode("utf-8"))
        self.assertEqual(parsed["title"], "合成任务")

    def test_top_level_may_be_non_object(self) -> None:
        # Type checking is the caller's job; the parser only guarantees JSON.
        self.assertEqual(loads_strict(b'["a", 1]'), ["a", 1])
        self.assertEqual(loads_strict(b"null"), None)

    def test_non_utf8_bytes(self) -> None:
        with expect_reason(IntakeReason.BODY_NOT_UTF8):
            loads_strict(b'{"a": "\xff\xfe"}')

    def test_bom_bytes_rejected(self) -> None:
        with expect_reason(IntakeReason.BODY_BOM):
            loads_strict(b'\xef\xbb\xbf{"a": 1}')

    def test_bom_str_rejected(self) -> None:
        with expect_reason(IntakeReason.BODY_BOM):
            loads_strict('\ufeff{"a": 1}')

    def test_duplicate_top_level_key(self) -> None:
        with expect_reason(IntakeReason.JSON_DUPLICATE_KEY):
            loads_strict('{"a": 1, "a": 2}')

    def test_duplicate_nested_key(self) -> None:
        with expect_reason(IntakeReason.JSON_DUPLICATE_KEY):
            loads_strict('{"outer": {"x": 1, "x": 2}}')

    def test_duplicate_key_in_array_element(self) -> None:
        with expect_reason(IntakeReason.JSON_DUPLICATE_KEY):
            loads_strict('[{"k": 1, "k": 2}]')

    def test_nan_literal(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            loads_strict('{"a": NaN}')

    def test_infinity_literal(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            loads_strict('{"a": Infinity}')

    def test_negative_infinity_literal(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            loads_strict('{"a": -Infinity}')

    def test_overflowing_float(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            loads_strict('{"a": 1e400}')

    def test_depth_within_limit(self) -> None:
        document = "[" * MAX_DEPTH + "0" + "]" * MAX_DEPTH
        parsed = loads_strict(document)
        self.assertIsInstance(parsed, list)

    def test_depth_bomb(self) -> None:
        document = "[" * (MAX_DEPTH + 1) + "0" + "]" * (MAX_DEPTH + 1)
        with expect_reason(IntakeReason.JSON_TOO_DEEP):
            loads_strict(document)

    def test_parser_recursion_is_mapped(self) -> None:
        document = "[" * 5_000 + "]" * 5_000
        with expect_reason(IntakeReason.JSON_TOO_DEEP):
            loads_strict(document)

    def test_lone_surrogate_escape(self) -> None:
        with expect_reason(IntakeReason.JSON_SURROGATE):
            loads_strict('{"a": "\\ud800"}')

    def test_invalid_json(self) -> None:
        for document in ('{"a": }', "{'a': 1}", '{"a": 1,}', "not json", "{}{}"):
            with self.subTest(document=document):
                with expect_reason(IntakeReason.JSON_INVALID):
                    loads_strict(document)

    def test_empty_document(self) -> None:
        for document in ("", "   \n\t", b"", b"  "):
            with self.subTest(document=document):
                with expect_reason(IntakeReason.JSON_INVALID):
                    loads_strict(document)

    def test_node_limit(self) -> None:
        document = "[" + ",".join("0" for _ in range(MAX_NODES + 1)) + "]"
        with expect_reason(IntakeReason.JSON_TOO_LARGE):
            loads_strict(document)

    def test_text_size_limit(self) -> None:
        document = '{"a": "' + "x" * 300_000 + '"}'
        with expect_reason(IntakeReason.JSON_TOO_LARGE):
            loads_strict(document)

    def test_integer_digit_bound(self) -> None:
        accepted = '{"a": ' + "9" * MAX_INTEGER_DIGITS + "}"
        self.assertEqual(loads_strict(accepted)["a"], int("9" * MAX_INTEGER_DIGITS))
        for token in ("9" * (MAX_INTEGER_DIGITS + 1), "9" * 5000, "-" + "9" * 5000):
            with self.subTest(length=len(token)):
                with expect_reason(IntakeReason.JSON_INTEGER_TOO_LARGE):
                    loads_strict('{"a": ' + token + "}")

    def test_oversized_integer_is_stable_reason_not_value_error(self) -> None:
        # CPython's own decimal limit is host configuration; the strict parser
        # must reject the token with a stable intake reason instead of letting a
        # bare ValueError escape.
        error = None
        try:
            loads_strict('{"a": ' + "9" * 5000 + "}")
        except Exception as exc:  # noqa: BLE001 - assert the exact class/reason
            error = exc
        self.assertIsInstance(error, IntakeError)
        self.assertIs(error.reason, IntakeReason.JSON_INTEGER_TOO_LARGE)
        self.assertNotIn("Exceeds the limit", str(error))

    def test_oversized_integer_in_array_and_nested(self) -> None:
        token = "9" * 5000
        for document in ("[" + token + "]", '{"a": {"b": [' + token + "]}}"):
            with self.subTest(document=document[:20]):
                with expect_reason(IntakeReason.JSON_INTEGER_TOO_LARGE):
                    loads_strict(document)

    def test_unsupported_payload_type(self) -> None:
        with self.assertRaises(TypeError):
            loads_strict(123)  # type: ignore[arg-type]

    def test_intake_error_detail_is_sanitized(self) -> None:
        error = IntakeError(IntakeReason.JSON_INVALID, "bad\x00\nvalue\u202e")
        self.assertEqual(error.detail, "badvalue")
        self.assertNotIn("\n", str(error))


class CanonicalJsonTest(unittest.TestCase):
    def test_compact_ascii_and_null_preserved(self) -> None:
        self.assertEqual(
            canonical_json_bytes({"b": 1, "a": [None, True]}),
            b'{"a":[null,true],"b":1}',
        )

    def test_ensure_ascii(self) -> None:
        self.assertEqual(canonical_json_bytes({"t": "合成"}), b'{"t":"\\u5408\\u6210"}')

    def test_key_order_does_not_change_digest(self) -> None:
        first = canonical_json_bytes({"kind": "maintainer", "repo_id": 1, "issue_number": 2})
        second = canonical_json_bytes({"issue_number": 2, "repo_id": 1, "kind": "maintainer"})
        self.assertEqual(first, second)

    def test_array_order_is_preserved(self) -> None:
        self.assertEqual(canonical_json_bytes(["x", "y"]), b'["x","y"]')
        self.assertEqual(canonical_json_bytes(["y", "x"]), b'["y","x"]')

    def test_rejects_nan(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            canonical_json_bytes({"x": float("nan")})

    def test_rejects_infinite(self) -> None:
        with expect_reason(IntakeReason.JSON_NONSTANDARD_NUMBER):
            canonical_json_bytes({"x": float("inf")})

    def test_rejects_lone_surrogate(self) -> None:
        with expect_reason(IntakeReason.JSON_SURROGATE):
            canonical_json_bytes({"x": "\ud800"})

    def test_rejects_unsupported_type(self) -> None:
        with expect_reason(IntakeReason.JSON_INVALID):
            canonical_json_bytes({"x": {1, 2}})


class Sha256HexTest(unittest.TestCase):
    def test_matches_hashlib(self) -> None:
        payload = b"synthetic bytes"
        self.assertEqual(sha256_hex(payload), hashlib.sha256(payload).hexdigest())

    def test_string_input(self) -> None:
        self.assertEqual(sha256_hex("合成"), hashlib.sha256("合成".encode("utf-8")).hexdigest())

    def test_lone_surrogate_string(self) -> None:
        with expect_reason(IntakeReason.JSON_SURROGATE):
            sha256_hex("\ud800")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
