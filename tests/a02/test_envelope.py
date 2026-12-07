"""A02 envelope tests: single v1 marker pair, one JSON fence, strict payload."""

from __future__ import annotations

import unittest

from agent_loop.intake.envelope import (
    CLOSE_MARKER,
    MAX_BODY_BYTES,
    OPEN_MARKER,
    parse_issue_body,
)
from agent_loop.intake.errors import IntakeReason
from agent_loop.intake.strictjson import sha256_hex

from .helpers import expect_reason, fixture_bytes, make_envelope_body

PAYLOAD = {"schema_version": "1.0.0", "source": "maintainer", "title": "Synthetic"}


class ValidEnvelopeTest(unittest.TestCase):
    def test_fixture_body_parses(self) -> None:
        body = fixture_bytes("envelope_valid.txt")
        parsed = parse_issue_body(body)
        self.assertEqual(parsed.payload["schema_version"], "1.0.0")
        self.assertEqual(parsed.payload["source"], "maintainer")
        self.assertEqual(parsed.body_sha256, sha256_hex(body))
        self.assertIn("Synthetic maintainer request", parsed.display_text)

    def test_display_text_excludes_markers_and_payload(self) -> None:
        body = make_envelope_body(PAYLOAD, before="before\n", after="\nafter")
        parsed = parse_issue_body(body)
        self.assertIn("before", parsed.display_text)
        self.assertIn("after", parsed.display_text)
        self.assertNotIn(OPEN_MARKER, parsed.display_text)
        self.assertNotIn(CLOSE_MARKER, parsed.display_text)
        self.assertNotIn("schema_version", parsed.display_text)

    def test_body_digest_covers_raw_bytes(self) -> None:
        body = make_envelope_body(PAYLOAD, after="\n")
        other = make_envelope_body(PAYLOAD, after="\n\n")
        self.assertNotEqual(parse_issue_body(body).body_sha256, parse_issue_body(other).body_sha256)

    def test_payload_text_and_digest(self) -> None:
        body = make_envelope_body(PAYLOAD)
        parsed = parse_issue_body(body)
        self.assertEqual(parsed.payload_sha256, sha256_hex(parsed.payload_text))
        self.assertIn('"schema_version"', parsed.payload_text)

    def test_crlf_body_parses(self) -> None:
        body = make_envelope_body(PAYLOAD).replace(b"\n", b"\r\n")
        parsed = parse_issue_body(body)
        self.assertEqual(parsed.payload["source"], "maintainer")

    def test_whitespace_between_marker_and_fence_allowed(self) -> None:
        body = (
            OPEN_MARKER
            + "\n\n   \n```json\n"
            + '{"a": 1}'
            + "\n```\n\n   \n"
            + CLOSE_MARKER
        ).encode("utf-8")
        self.assertEqual(parse_issue_body(body).payload, {"a": 1})

    def test_size_limit_is_inclusive(self) -> None:
        body = make_envelope_body(PAYLOAD)
        padding = MAX_BODY_BYTES - len(body)
        self.assertGreater(padding, 0)
        exact = body + b"x" * padding
        self.assertEqual(len(exact), MAX_BODY_BYTES)
        self.assertEqual(parse_issue_body(exact).payload["source"], "maintainer")

    def test_bytearray_and_memoryview_accepted(self) -> None:
        body = make_envelope_body(PAYLOAD)
        self.assertEqual(parse_issue_body(bytearray(body)).body_sha256, sha256_hex(body))
        self.assertEqual(parse_issue_body(memoryview(body)).body_sha256, sha256_hex(body))


class EnvelopeRejectTest(unittest.TestCase):
    def test_body_too_large(self) -> None:
        body = make_envelope_body(PAYLOAD) + b"x" * (MAX_BODY_BYTES + 1)
        with expect_reason(IntakeReason.BODY_TOO_LARGE):
            parse_issue_body(body)

    def test_non_utf8(self) -> None:
        with expect_reason(IntakeReason.BODY_NOT_UTF8):
            parse_issue_body(OPEN_MARKER.encode() + b"\xff\xfe" + CLOSE_MARKER.encode())

    def test_bom(self) -> None:
        body = b"\xef\xbb\xbf" + make_envelope_body(PAYLOAD)
        with expect_reason(IntakeReason.BODY_BOM):
            parse_issue_body(body)

    def test_missing_markers(self) -> None:
        with expect_reason(IntakeReason.ENVELOPE_MISSING):
            parse_issue_body(b"no envelope here")
        with expect_reason(IntakeReason.ENVELOPE_MISSING):
            parse_issue_body(b'plain text ```json\n{"a": 1}\n```')

    def test_missing_close_marker(self) -> None:
        body = (OPEN_MARKER + '\n```json\n{"a": 1}\n```\n').encode("utf-8")
        with expect_reason(IntakeReason.ENVELOPE_MISSING):
            parse_issue_body(body)

    def test_duplicate_open_marker_in_fixture(self) -> None:
        with expect_reason(IntakeReason.ENVELOPE_DUPLICATE):
            parse_issue_body(fixture_bytes("envelope_duplicate_envelope.txt"))

    def test_duplicate_close_marker(self) -> None:
        body = make_envelope_body(PAYLOAD, after="\n" + CLOSE_MARKER)
        with expect_reason(IntakeReason.ENVELOPE_DUPLICATE):
            parse_issue_body(body)

    def test_markers_out_of_order(self) -> None:
        with expect_reason(IntakeReason.ENVELOPE_ORDER):
            parse_issue_body(fixture_bytes("envelope_order.txt"))

    def test_unknown_envelope_version(self) -> None:
        with expect_reason(IntakeReason.SCHEMA_UNKNOWN_VERSION):
            parse_issue_body(fixture_bytes("envelope_unknown_version.txt"))

    def test_marker_spelling_variant_rejected(self) -> None:
        body = "<!--issue-task:v1-->\n```json\n{}\n```\n" + CLOSE_MARKER
        with expect_reason(IntakeReason.ENVELOPE_INVALID):
            parse_issue_body(body.encode("utf-8"))

    def test_two_json_fences(self) -> None:
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(fixture_bytes("envelope_two_fences.txt"))

    def test_non_json_fence_language(self) -> None:
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(fixture_bytes("envelope_wrong_language.txt"))

    def test_missing_fence(self) -> None:
        body = (OPEN_MARKER + '\n{"a": 1}\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_unterminated_fence(self) -> None:
        body = (OPEN_MARKER + '\n```json\n{"a": 1}\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_empty_payload(self) -> None:
        body = (OPEN_MARKER + "\n```json\n\n```\n" + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_empty_envelope_region(self) -> None:
        body = (OPEN_MARKER + "   \n  " + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_text_inside_envelope(self) -> None:
        body = (OPEN_MARKER + '\nnote: run this\n```json\n{"a": 1}\n```\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_trailing_content_inside_envelope(self) -> None:
        body = (OPEN_MARKER + '\n```json\n{"a": 1}\n```\ntrailing\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_indented_fence_rejected(self) -> None:
        body = (OPEN_MARKER + '\n  ```json\n{"a": 1}\n  ```\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.FENCE_INVALID):
            parse_issue_body(body)

    def test_payload_not_object(self) -> None:
        for payload in ('["a"]', '"text"', "1", "null"):
            with self.subTest(payload=payload):
                body = (OPEN_MARKER + "\n```json\n" + payload + "\n```\n" + CLOSE_MARKER).encode("utf-8")
                with expect_reason(IntakeReason.JSON_INVALID):
                    parse_issue_body(body)

    def test_duplicate_json_key_in_payload(self) -> None:
        body = (OPEN_MARKER + '\n```json\n{"a": 1, "a": 2}\n```\n' + CLOSE_MARKER).encode("utf-8")
        with expect_reason(IntakeReason.JSON_DUPLICATE_KEY):
            parse_issue_body(body)

    def test_second_envelope_hidden_in_display_text(self) -> None:
        body = make_envelope_body(PAYLOAD, after="\nquoted example:\n" + OPEN_MARKER)
        with expect_reason(IntakeReason.ENVELOPE_DUPLICATE):
            parse_issue_body(body)

    def test_non_bytes_body(self) -> None:
        with self.assertRaises(TypeError):
            parse_issue_body("not bytes")  # type: ignore[arg-type]


if __name__ == "__main__":  # pragma: no cover
    import unittest as _unittest

    _unittest.main()
