"""Control-plane task projection tests (R2: A01-02, A01-09).

The projection must reject credential-shaped field names and capability-token
echoes at any depth, reject non-string mapping keys (duplicate JSON key
coercion), and enforce depth/node/string/byte budgets before serialization.
"""

from __future__ import annotations

import unittest

from agent_loop.providers.opencode_go import (
    MAX_TASK_DEPTH,
    MAX_TASK_NODES,
    MAX_TASK_STRING_CHARS,
    ConfigInvalid,
    ProtocolViolation,
    ReasonCode,
    RequestTooLarge,
    is_credential_field,
    normalize_field_name,
    project_task,
)

from . import support


class FieldNameTests(unittest.TestCase):
    def test_credential_shaped_names_are_detected(self) -> None:
        for name in (
            "api_key",
            "apiKey",
            "API_KEY",
            "client_secret",
            "refresh_token",
            "authorization",
            "cookie",
            "privateKey",
            "access-key",
            "pass" + "word",
            "passwd",
            "credentials",
            "capability",
            "session",
            "x-api-key",
            "github_token",
        ):
            with self.subTest(name=name):
                self.assertTrue(is_credential_field(name))

    def test_benign_names_are_not_flagged(self) -> None:
        for name in ("prompt", "task_id", "description", "monkey", "author", "oauth", "notes"):
            with self.subTest(name=name):
                self.assertFalse(is_credential_field(name))

    def test_normalization_handles_camel_and_separators(self) -> None:
        self.assertEqual(normalize_field_name("apiKey")[0], "api_key")
        self.assertEqual(normalize_field_name("API-KEY")[0], "api_key")
        self.assertEqual(normalize_field_name("x__key")[0], "x_key")


class ProjectTaskPositiveTests(unittest.TestCase):
    def test_benign_structure_is_projected_and_detached(self) -> None:
        task = {
            "prompt": "implement the thing",
            "task_id": "task-1",
            "files": ["src/a.py", "src/b/c.py"],
            "meta": {"attempt": 1, "ratio": 0.5, "done": False, "note": None},
        }
        projected = project_task(
            task, capability_token=support.CANARY_CAPABILITY_TOKEN, max_bytes=4096
        )
        self.assertEqual(projected, task)
        self.assertIsNot(projected, task)
        self.assertIsNot(projected["files"], task["files"])
        self.assertIsNot(projected["meta"], task["meta"])
        projected["prompt"] = "mutated"
        self.assertEqual(task["prompt"], "implement the thing")

    def test_key_order_is_preserved(self) -> None:
        task = {"prompt": "x", "task_id": "task-1"}
        projected = project_task(
            task, capability_token=support.CANARY_CAPABILITY_TOKEN, max_bytes=4096
        )
        self.assertEqual(list(projected), ["prompt", "task_id"])

    def test_tuples_are_projected_to_lists(self) -> None:
        projected = project_task(
            {"files": ("a.py", "b.py")},
            capability_token=support.CANARY_CAPABILITY_TOKEN,
            max_bytes=4096,
        )
        self.assertEqual(projected["files"], ["a.py", "b.py"])
        self.assertIsInstance(projected["files"], list)


class ProjectTaskNegativeTests(unittest.TestCase):
    def project(self, task: object, *, max_bytes: int = 65536) -> dict[str, object]:
        return project_task(
            task, capability_token=support.CANARY_CAPABILITY_TOKEN, max_bytes=max_bytes
        )

    def test_rejects_credential_fields_at_any_depth(self) -> None:
        cases = [
            {"prompt": "x", "api_key": support.CANARY_API_KEY},
            {"prompt": "x", "meta": {"client_secret": "canary"}},
            {"prompt": "x", "items": [{"nested": {"access_token": "canary"}}]},
            {"prompt": "x", "Authorization": "Bearer canary"},
        ]
        for task in cases:
            with self.subTest(task=task):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project(task)
                self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)
                self.assertIn("credential_field", caught.exception.detail)

    def test_rejects_capability_token_reflection(self) -> None:
        token = support.CANARY_CAPABILITY_TOKEN
        cases = [
            {"prompt": f"use {token} please"},
            {"prompt": "x", "meta": {"note": f"prefix-{token}-suffix"}},
            {"prompt": "x", "items": ["a", token]},
        ]
        for task in cases:
            with self.subTest(task=task):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project(task)
                self.assertIn("capability_reflection", caught.exception.detail)

    def test_rejects_non_string_mapping_keys(self) -> None:
        cases = [
            {"prompt": "x", 1: "int-key"},
            {"prompt": "x", "1": "string-key", 1: "int-key"},
            {"prompt": "x", None: "none-key"},
            {"prompt": "x", True: "bool-key"},
            {"prompt": "x", ("a",): "tuple-key"},
            {1: {"prompt": "x"}},
        ]
        for task in cases:
            with self.subTest(task=task):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project(task)
                self.assertIn("key_type", caught.exception.detail)

    def test_rejects_unsupported_value_types(self) -> None:
        for value in (b"bytes", {1, 2}, object(), complex(1, 2)):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project({"prompt": "x", "value": value})
                self.assertIn("payload.type", caught.exception.detail)

    def test_rejects_non_finite_floats(self) -> None:
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project({"prompt": "x", "value": value})
                self.assertIn("non_finite", caught.exception.detail)

    def test_rejects_unsafe_strings(self) -> None:
        for value in ("nul\x00byte", "lone\ud800surrogate"):
            with self.subTest(value=value):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project({"prompt": value})
                self.assertIn("string", caught.exception.detail)

    def test_rejects_depth_and_node_overruns(self) -> None:
        deep: dict[str, object] = {"leaf": "x"}
        for _ in range(MAX_TASK_DEPTH + 1):
            deep = {"nested": deep}
        with self.assertRaises(ProtocolViolation) as caught:
            self.project(deep)
        self.assertIn("depth", caught.exception.detail)

        too_many = {"prompt": "x", "items": list(range(MAX_TASK_NODES + 1))}
        with self.assertRaises(ProtocolViolation) as caught:
            self.project(too_many)
        self.assertIn("nodes", caught.exception.detail)

    def test_rejects_oversized_string_and_body(self) -> None:
        with self.assertRaises(ProtocolViolation) as caught:
            self.project({"prompt": "x" * (MAX_TASK_STRING_CHARS + 1)})
        self.assertIn("string_length", caught.exception.detail)

        with self.assertRaises(RequestTooLarge) as caught:
            self.project({"prompt": "x" * 200}, max_bytes=64)
        self.assertIs(caught.exception.reason, ReasonCode.REQUEST_TOO_LARGE)
        self.assertIn("payload.size", caught.exception.detail)

    def test_rejects_bad_inputs(self) -> None:
        for task in (["list"], "text", 42, None):
            with self.subTest(task=task):
                with self.assertRaises(ProtocolViolation) as caught:
                    self.project(task)  # type: ignore[arg-type]
                self.assertIn("task_type", caught.exception.detail)
        with self.assertRaises(ProtocolViolation):
            project_task({"prompt": "x"}, capability_token="", max_bytes=64)
        with self.assertRaises(ValueError):
            project_task(
                {"prompt": "x"},
                capability_token="synthetic-capability-token-0001",
                max_bytes=0,
            )


if __name__ == "__main__":
    unittest.main()
