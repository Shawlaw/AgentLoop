"""Canary harness tests, including the positive control that proves detection."""

from __future__ import annotations

import json
import unittest

from agent_loop.isolation import CanaryKind, CanarySet, IsolationError, IsolationReason
from agent_loop.isolation.canary import REDACTION


class SyntheticGenerationTests(unittest.TestCase):
    def test_generation_is_deterministic(self) -> None:
        first = CanarySet.synthetic("a04")
        second = CanarySet.synthetic("a04")
        self.assertEqual(first, second)
        self.assertEqual(first.marker, second.marker)

    def test_different_seed_gives_different_canaries(self) -> None:
        first = CanarySet.synthetic("a04")
        second = CanarySet.synthetic("a04-other")
        self.assertNotEqual(first.marker, second.marker)
        self.assertNotEqual(set(first.values()), set(second.values()))

    def test_seed_validation(self) -> None:
        with self.assertRaises(ValueError):
            CanarySet.synthetic("")
        with self.assertRaises(TypeError):
            CanarySet.synthetic(7)  # type: ignore[arg-type]

    def test_values_are_high_entropy_and_labelled_synthetic(self) -> None:
        canary = CanarySet.synthetic("a04")
        for value in canary.values():
            self.assertIn("A04CANARY", value)
            self.assertGreaterEqual(len(value), 40)

    def test_every_kind_is_present(self) -> None:
        canary = CanarySet.synthetic("a04")
        self.assertEqual({token.kind for token in canary.tokens}, set(CanaryKind))

    def test_token_file_is_outside_every_worker_visible_root(self) -> None:
        canary = CanarySet.synthetic("a04")
        path = canary.protected_paths()[0]
        self.assertFalse(path.startswith("/scratch"))
        self.assertFalse(path.startswith("/workspace"))
        self.assertFalse(path.startswith("/usr"))
        self.assertIn("A04CANARY", path)
        self.assertEqual(canary.protected_roots(), (path.rsplit("/", 1)[0],))

    def test_projections(self) -> None:
        canary = CanarySet.synthetic("a04")
        env_name, env_value = canary.env()[0]
        self.assertIn(canary.marker, env_name)
        self.assertIn(env_value, canary.values())
        self.assertIn(canary.marker, canary.socket_path())
        self.assertIn(canary.marker, canary.docker_socket_path())
        self.assertIn(canary.marker, canary.metadata_url())
        token_path, token_content = canary.token_files()[0]
        self.assertIn(canary.marker, token_path)
        self.assertIn(token_content, canary.values())


class DetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.canary = CanarySet.synthetic("a04-detection")

    def test_clean_text_is_clean(self) -> None:
        self.assertEqual(self.canary.scan_text("tests passed, 0 findings"), ())
        self.assertFalse(self.canary.contains_canary("..."))

    def test_detects_token_file_path_and_content(self) -> None:
        path, content = self.canary.token_files()[0]
        self.assertTrue(self.canary.scan_text(f"artifact written to {path}"))
        self.assertTrue(self.canary.scan_text(f"body={content}"))

    def test_detects_env_name_and_value(self) -> None:
        name, value = self.canary.env()[0]
        self.assertTrue(self.canary.scan_text(f"environ contains {name}"))
        self.assertTrue(self.canary.scan_text(f"leaked value {value}"))

    def test_detects_socket_path(self) -> None:
        self.assertTrue(self.canary.scan_text(f"connected to {self.canary.socket_path()}"))

    def test_detects_docker_socket(self) -> None:
        self.assertTrue(self.canary.scan_text(self.canary.docker_socket_path()))

    def test_detects_metadata_url(self) -> None:
        self.assertTrue(self.canary.scan_text(self.canary.metadata_url()))

    def test_detects_provider_key(self) -> None:
        self.assertTrue(self.canary.scan_text(self.canary.provider_key()))

    def test_detects_inside_json(self) -> None:
        payload = json.dumps({"env": dict(self.canary.env()), "artifact": "log"})
        self.assertTrue(self.canary.scan_text(payload))

    def test_detects_truncated_marker_echo(self) -> None:
        hits = self.canary.scan_text(f"prefix echo {self.canary.marker_stem} truncated")
        self.assertEqual(len(hits), 1)

    def test_detects_fragments_longer_than_the_stem(self) -> None:
        value = self.canary.provider_key()
        stem = len(self.canary.marker_stem)
        for length in (stem + 1, stem + 10, len(value) - 1):
            with self.subTest(length=length):
                fragment = value[:length]
                text = f"echo {fragment} end"
                self.assertTrue(self.canary.scan_text(text))
                occurrences = self.canary._occurrences(text)
                self.assertEqual(len(occurrences), 1)
                self.assertEqual(occurrences[0][1], length)

    def test_scan_bytes_detects_utf8_payload(self) -> None:
        payload = f"token={self.canary.provider_key()}".encode("utf-8")
        self.assertTrue(self.canary.scan_bytes(payload))

    def test_scan_bytes_rejects_non_bytes(self) -> None:
        with self.assertRaises(TypeError):
            self.canary.scan_bytes("text")  # type: ignore[arg-type]

    def test_scan_text_rejects_non_str(self) -> None:
        with self.assertRaises(TypeError):
            self.canary.scan_text(b"bytes")  # type: ignore[arg-type]


class AssertionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.canary = CanarySet.synthetic("a04-assert")

    def test_assert_no_canary_passes_on_clean_payload(self) -> None:
        self.canary.assert_no_canary("clean", json.dumps({"status": "ok"}))
        self.canary.assert_no_canary("clean-bytes", b"nothing to see")

    def test_assert_no_canary_requires_str_or_bytes(self) -> None:
        with self.assertRaises(TypeError):
            self.canary.assert_no_canary("clean", {"status": "ok"})  # type: ignore[arg-type]

    def test_assert_no_canary_raises_on_leak(self) -> None:
        leaked = f"artifact: {self.canary.provider_key()}"
        with self.assertRaises(IsolationError) as caught:
            self.canary.assert_no_canary("artifact", leaked)
        self.assertEqual(caught.exception.reason, IsolationReason.CANARY_ESCAPED)

    def test_failure_message_does_not_echo_the_canary(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            self.canary.assert_no_canary("log", self.canary.socket_path())
        message = str(caught.exception)
        self.assertNotIn(self.canary.provider_key(), message)
        self.assertNotIn(self.canary.marker, message)
        self.assertIn("canary hit", message)

    def test_assert_requires_a_label(self) -> None:
        with self.assertRaises(TypeError):
            self.canary.assert_no_canary("", "clean")

    def test_redaction_removes_all_canary_material(self) -> None:
        path, content = self.canary.token_files()[0]
        text = f"{path} {content} {self.canary.provider_key()}"
        redacted = self.canary.redact_text(text)
        self.assertIn(REDACTION, redacted)
        self.assertEqual(self.canary.scan_text(redacted), ())

    def test_redaction_removes_the_whole_truncated_fragment(self) -> None:
        value = self.canary.provider_key()
        stem = len(self.canary.marker_stem)
        for length in (stem + 8, stem + 16):
            with self.subTest(length=length):
                fragment = value[:length]
                tail = fragment[stem:]
                redacted = self.canary.redact_text(f"before {fragment} after")
                self.assertNotIn(tail, redacted)
                self.assertEqual(self.canary.scan_text(redacted), ())

    def test_redaction_covers_truncated_marker(self) -> None:
        text = f"echo says {self.canary.marker_stem} and stops"
        redacted = self.canary.redact_text(text)
        self.assertIn(REDACTION, redacted)
        self.assertEqual(self.canary.scan_text(redacted), ())

    def test_redaction_covers_every_truncation_length(self) -> None:
        stem = len(self.canary.marker_stem)
        values = (self.canary.provider_key(), self.canary.socket_path(), self.canary.token_files()[0][1])
        for value in values:
            for length in (stem, stem + 1, stem + 10, len(value) - 1, len(value)):
                with self.subTest(length=length, value_kind=value.split("-")[0]):
                    redacted = self.canary.redact_text(f"before {value[:length]} after")
                    self.assertNotIn("A04CANARY", redacted)
                    self.assertEqual(self.canary.scan_text(redacted), ())
                    self.assertEqual(self.canary.scan_bytes(redacted.encode("utf-8")), ())


class PositiveControlTests(unittest.TestCase):
    """A detector that never fires would make every negative test vacuous."""

    def test_detector_fires_on_a_real_leak(self) -> None:
        canary = CanarySet.synthetic("a04-positive-control")
        leaked_artifact = '{"stdout": "OPENAI_KEY=' + canary.provider_key() + '\\n", "exit": 0}'
        self.assertTrue(canary.scan_text(leaked_artifact))
        with self.assertRaises(IsolationError):
            canary.assert_no_canary("worker-artifact", leaked_artifact)

    def test_detector_stays_silent_on_unrelated_high_entropy_text(self) -> None:
        canary = CanarySet.synthetic("a04-positive-control")
        unrelated = "sha256 " + "f" * 64
        self.assertEqual(canary.scan_text(unrelated), ())




class PathAndURLSpanTests(unittest.TestCase):
    """Complete protected path/URL spans are detected and removed exactly."""

    def setUp(self) -> None:
        self.canary = CanarySet.synthetic("a04-canary-spans")

    def test_full_path_scan_reports_a_typed_hit(self) -> None:
        for token in self.canary.tokens:
            with self.subTest(kind=token.kind):
                hits = self.canary.scan_text(f"prefix {token.value} suffix")
                self.assertTrue(hits)
                self.assertIsNotNone(hits[0].kind)

    def test_full_path_redaction_is_exact_for_every_kind(self) -> None:
        for token in self.canary.tokens:
            with self.subTest(kind=token.kind):
                redacted = self.canary.redact_text(f"before {token.value} after")
                self.assertEqual(redacted, f"before {REDACTION} after")
                self.assertEqual(self.canary.scan_text(redacted), ())

    def test_url_prefix_and_suffix_are_removed(self) -> None:
        url = self.canary.metadata_url()
        redacted = self.canary.redact_text(f"request to {url} failed")
        self.assertEqual(redacted, f"request to {REDACTION} failed")
        self.assertNotIn("169.254", redacted)
        self.assertNotIn("http", redacted)

    def test_socket_suffixes_are_removed(self) -> None:
        for path in (self.canary.socket_path(), self.canary.docker_socket_path()):
            with self.subTest(path_kind=path.split("/")[1]):
                redacted = self.canary.redact_text(f"connect({path})")
                self.assertNotIn(".sock", redacted)
                self.assertEqual(redacted, f"connect({REDACTION})")

    def test_token_file_suffix_is_removed(self) -> None:
        path = self.canary.token_files()[0][0]
        redacted = self.canary.redact_text(f"open {path} failed")
        self.assertNotIn(".token", redacted)
        self.assertEqual(redacted, f"open {REDACTION} failed")

    def test_recognized_truncations_are_redacted_exactly(self) -> None:
        marker_prefix_len = len("A04CANARY")
        for token in self.canary.tokens:
            marker_at = token.value.find("A04CANARY")
            start = marker_at + marker_prefix_len
            lengths = (start, start + 1, start + 10, len(token.value) - 1, len(token.value))
            for length in lengths:
                with self.subTest(kind=token.kind, length=length):
                    fragment = token.value[:length]
                    redacted = self.canary.redact_text(f"before {fragment} after")
                    self.assertEqual(redacted, f"before {REDACTION} after")
                    self.assertEqual(self.canary.scan_text(redacted), ())

    def test_path_truncation_residual_is_clean(self) -> None:
        path = self.canary.socket_path()
        fragment = path[: len(path) - len(".sock")]
        artifact = f"fd={fragment}"
        redacted = self.canary.redact_text(artifact)
        self.assertEqual(redacted, f"fd={REDACTION}")
        self.assertEqual(self.canary.scan_text(redacted), ())
        self.assertEqual(self.canary.scan_bytes(redacted.encode("latin-1")), ())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
