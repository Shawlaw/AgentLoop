"""A02 task-id tests: protocol idempotency keys and local maintainer keys."""

from __future__ import annotations

import hashlib
import json
import unittest

from agent_loop.intake.errors import IntakeReason
from agent_loop.intake.taskid import (
    MAINTAINER_SOURCE,
    compute_maintainer_task_id,
    compute_upstream_task_id,
    expected_upstream_task_id,
    is_task_id,
    parse_event_id,
    validate_ref,
    validate_repository,
    verify_upstream_task_id,
)

from .helpers import FROM_SHA, REPO_ID, TO_SHA, contract_fixture_json, expect_reason, make_task


class UpstreamTaskIdTest(unittest.TestCase):
    def test_reproduces_frozen_fixture(self) -> None:
        fixture = contract_fixture_json("task.valid.json")
        upstream = fixture["upstream"]
        kind, key = upstream["event_id"].split(":", 1)
        computed = compute_upstream_task_id(
            target_repo=fixture["repository"],
            upstream_repo=upstream["repository"],
            ref=upstream["ref"],
            from_sha=upstream["from_sha"],
            to_sha=upstream["to_sha"],
            event_kind=kind,
            event_key=key,
        )
        self.assertEqual(computed, fixture["task_id"])

    def test_matches_documented_canonical_array(self) -> None:
        elements = [
            "upstream-sync",
            "Example/Camera",
            "Example/Upstream",
            "refs/heads/main",
            FROM_SHA,
            TO_SHA,
            "commit-range",
            "range",
        ]
        document = json.dumps(elements, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        expected = "task-" + hashlib.sha256(document).hexdigest()
        self.assertEqual(
            compute_upstream_task_id(
                target_repo="Example/Camera",
                upstream_repo="Example/Upstream",
                ref="refs/heads/main",
                from_sha=FROM_SHA,
                to_sha=TO_SHA,
                event_kind="commit-range",
                event_key="range",
            ),
            expected,
        )

    def test_deterministic(self) -> None:
        first = compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, "commit-range", "range")
        second = compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, "commit-range", "range")
        self.assertEqual(first, second)
        self.assertTrue(is_task_id(first))

    def test_null_baseline_is_distinct(self) -> None:
        with_null = compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", None, TO_SHA, "commit-range", "range")
        without_null = compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, "commit-range", "range")
        self.assertNotEqual(with_null, without_null)

    def test_each_input_changes_the_id(self) -> None:
        base = dict(
            target_repo="Example/Camera",
            upstream_repo="Example/Upstream",
            ref="refs/heads/main",
            from_sha=FROM_SHA,
            to_sha=TO_SHA,
            event_kind="commit-range",
            event_key="range",
        )
        baseline = compute_upstream_task_id(**base)
        mutations = {
            "target_repo": "Example/Other",
            "upstream_repo": "Example/OtherUpstream",
            "ref": "refs/tags/v1.0.0",
            "from_sha": "d" * 40,
            "to_sha": "e" * 40,
            "event_kind": "release",
            "event_key": "other",
        }
        seen = {baseline}
        for field, replacement in mutations.items():
            with self.subTest(field=field):
                candidate = compute_upstream_task_id(**{**base, field: replacement})
                self.assertNotIn(candidate, seen)
                seen.add(candidate)

    def test_invalid_repository(self) -> None:
        for repo in ("Example", "Example/", "/Up", "Exa mple/Camera", "", "a/b/c"):
            with self.subTest(repo=repo):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    compute_upstream_task_id(repo, "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, "commit-range", "range")

    def test_invalid_sha(self) -> None:
        for sha in ("a" * 39, "a" * 41, "A" * 40, "z" * 40, 123, ""):
            with self.subTest(sha=sha):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, sha, "commit-range", "range")

    def test_invalid_event_kind(self) -> None:
        for kind in ("Commit Range", "", "COMMIT-RANGE", "-release", "a" * 40):
            with self.subTest(kind=kind):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, kind, "range")

    def test_invalid_event_key(self) -> None:
        for key in ("", "with space", "line\nbreak", "k" * 201):
            with self.subTest(key=key):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    compute_upstream_task_id("Example/Camera", "Example/Upstream", "refs/heads/main", FROM_SHA, TO_SHA, "commit-range", key)


class VerifyUpstreamTaskIdTest(unittest.TestCase):
    def test_generated_task_verifies(self) -> None:
        verify_upstream_task_id(make_task())

    def test_tampered_id_detected(self) -> None:
        task = make_task()
        task["task_id"] = "task-" + "0" * 64
        with expect_reason(IntakeReason.TASK_ID_MISMATCH):
            verify_upstream_task_id(task)

    def test_field_changed_after_id_computation(self) -> None:
        task = make_task()
        task["upstream"]["to_sha"] = "d" * 40
        with expect_reason(IntakeReason.TASK_ID_MISMATCH):
            verify_upstream_task_id(task)

    def test_event_id_changed_after_computation(self) -> None:
        task = make_task()
        task["upstream"]["event_id"] = "commit-range:other"
        with expect_reason(IntakeReason.TASK_ID_MISMATCH):
            verify_upstream_task_id(task)

    def test_missing_upstream(self) -> None:
        task = make_task()
        task.pop("upstream")
        with expect_reason(IntakeReason.TASK_ID_INVALID):
            verify_upstream_task_id(task)

    def test_non_upstream_source(self) -> None:
        task = make_task()
        task["source"] = MAINTAINER_SOURCE
        with expect_reason(IntakeReason.TASK_ID_INVALID):
            verify_upstream_task_id(task)

    def test_missing_field_inside_upstream(self) -> None:
        task = make_task()
        task["upstream"].pop("from_sha")
        with expect_reason(IntakeReason.TASK_ID_INVALID):
            verify_upstream_task_id(task)

    def test_expected_id_matches_compute(self) -> None:
        task = make_task()
        self.assertEqual(expected_upstream_task_id(task), task["task_id"])


class MaintainerTaskIdTest(unittest.TestCase):
    def test_stable(self) -> None:
        self.assertEqual(compute_maintainer_task_id(REPO_ID, 7), compute_maintainer_task_id(REPO_ID, 7))
        self.assertTrue(is_task_id(compute_maintainer_task_id(REPO_ID, 7)))

    def test_distinguishes_inputs(self) -> None:
        values = {
            compute_maintainer_task_id(REPO_ID, 7),
            compute_maintainer_task_id(REPO_ID, 8),
            compute_maintainer_task_id(REPO_ID + 1, 7),
        }
        self.assertEqual(len(values), 3)

    def test_does_not_collide_with_upstream_namespace(self) -> None:
        upstream = make_task()["task_id"]
        self.assertNotEqual(compute_maintainer_task_id(REPO_ID, 7), upstream)

    def test_rejects_invalid_inputs(self) -> None:
        for repo_id, issue_number in ((0, 1), (1, 0), (-1, 1), (True, 1), (1, "2"), (1.5, 1)):
            with self.subTest(repo_id=repo_id, issue_number=issue_number):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    compute_maintainer_task_id(repo_id, issue_number)  # type: ignore[arg-type]


class RefAndEventTest(unittest.TestCase):
    def test_valid_refs(self) -> None:
        for ref in ("refs/heads/main", "refs/heads/feature/x", "refs/tags/v1.0.0", "refs/heads/a-b_c.d"):
            with self.subTest(ref=ref):
                self.assertEqual(validate_ref(ref), ref)

    def test_invalid_refs(self) -> None:
        for ref in (
            "main",
            "heads/main",
            "refs/pull/1/head",
            "refs/heads/",
            "refs/heads",
            "refs/heads//x",
            "refs/heads/../main",
            "refs/heads/x/",
            "refs/heads/.hidden",
            "refs/heads/x.lock",
            "refs/heads/x y",
            "refs/heads/x\n",
            "refs/heads/" + "a" * 300,
        ):
            with self.subTest(ref=ref):
                with expect_reason(IntakeReason.REF_INVALID):
                    validate_ref(ref)

    def test_non_string_ref(self) -> None:
        for ref in (None, 1, ["refs/heads/main"]):
            with self.subTest(ref=ref):
                with expect_reason(IntakeReason.REF_INVALID):
                    validate_ref(ref)

    def test_parse_event_id_splits_once(self) -> None:
        self.assertEqual(parse_event_id("commit-range:range"), ("commit-range", "range"))
        self.assertEqual(parse_event_id("security:GHSA-1234:2026-12-07"), ("security", "GHSA-1234:2026-12-07"))

    def test_parse_event_id_requires_colon(self) -> None:
        for value in ("range", ":range", "kind:", "", None, 1):
            with self.subTest(value=value):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    parse_event_id(value)

    def test_repository_validation(self) -> None:
        self.assertEqual(validate_repository("Example/Camera"), "Example/Camera")
        for repo in ("Example", "Example/", "/Camera", "a/b/c", "a b/c", ""):
            with self.subTest(repo=repo):
                with expect_reason(IntakeReason.TASK_ID_INVALID):
                    validate_repository(repo)

    def test_is_task_id(self) -> None:
        self.assertTrue(is_task_id("task-" + "a" * 64))
        for value in ("task-" + "A" * 64, "task-" + "a" * 63, "Task-" + "a" * 64, "", None, 1):
            with self.subTest(value=value):
                self.assertFalse(is_task_id(value))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
