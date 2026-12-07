"""A02 normalize tests: manual Issue to frozen-schema task, fail-closed edges."""

from __future__ import annotations

import unittest
from dataclasses import replace

from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.normalize import ManualIssueMeta, normalize_manual_issue
from agent_loop.intake.schemas import validate_task
from agent_loop.intake.taskid import compute_maintainer_task_id

from .helpers import (
    DEFAULT_SCOPE,
    REPO_FULL_NAME,
    REPO_ID,
    SCANNER_RUNNER_ACTOR_ID,
    SECOND_MAINTAINER_ACTOR_ID,
    digest,
    expect_reason,
    make_issue_metadata,
    make_manual_authorization_record,
    make_manual_meta,
    make_trusted_config,
)

TITLE = "Add synthetic endpoint"
REQUIREMENTS = ("Add the endpoint in src/agent_loop/intake/extra.py",)
ACCEPTANCE = ("Tests cover the endpoint in tests/a02",)


class NormalizeSuccessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.meta = make_manual_meta()

    def _normalize(self, **overrides) -> dict:
        arguments = {
            "issue_meta": self.meta,
            "trusted": self.config,
            "authorization_scope": DEFAULT_SCOPE,
            "title": TITLE,
            "requirements": REQUIREMENTS,
            "acceptance": ACCEPTANCE,
        }
        arguments.update(overrides)
        return normalize_manual_issue(**arguments)

    def test_valid_manual_issue(self) -> None:
        task = self._normalize()
        validate_task(task)
        self.assertEqual(
            set(task),
            {
                "schema_version",
                "task_id",
                "source",
                "type",
                "repository",
                "priority_hint",
                "title",
                "requirements",
                "acceptance",
            },
        )
        self.assertEqual(task["schema_version"], "1.0.0")
        self.assertEqual(task["source"], "maintainer")
        self.assertEqual(task["type"], "feature")
        self.assertEqual(task["repository"], REPO_FULL_NAME)
        self.assertEqual(task["priority_hint"], "P2")
        self.assertEqual(task["title"], TITLE)
        self.assertEqual(task["requirements"], list(REQUIREMENTS))
        self.assertEqual(task["acceptance"], list(ACCEPTANCE))
        self.assertEqual(task["task_id"], compute_maintainer_task_id(REPO_ID, self.meta.issue.issue_number))
        self.assertNotIn("upstream", task)

    def test_task_type_and_priority_from_trusted_metadata(self) -> None:
        meta = make_manual_meta(task_type="bug", priority_hint="P1")
        task = self._normalize(issue_meta=meta)
        self.assertEqual(task["type"], "bug")
        self.assertEqual(task["priority_hint"], "P1")

    def test_control_characters_stripped(self) -> None:
        task = self._normalize(
            title="Fix\x00 the\nbug\tnow",
            requirements=("Keep\r\nsource\rclean",),
        )
        self.assertEqual(task["title"], "Fix the bug now")
        self.assertEqual(task["requirements"], ["Keep source clean"])

    def test_unicode_preserved(self) -> None:
        task = self._normalize(title="修复合成端点", requirements=("添加端点",), acceptance=("测试通过",))
        self.assertEqual(task["title"], "修复合成端点")
        self.assertEqual(task["requirements"], ["添加端点"])

    def test_title_length_boundary(self) -> None:
        task = self._normalize(title="t" * 200)
        self.assertEqual(len(task["title"]), 200)

    def test_whitespace_trimmed(self) -> None:
        task = self._normalize(requirements=("  spaced requirement  ",))
        self.assertEqual(task["requirements"], ["spaced requirement"])

    def test_url_is_not_treated_as_scope_path(self) -> None:
        task = self._normalize(
            requirements=("Port behaviour described at https://github.com/Example/Other/blob/main/docs/x.md",)
        )
        self.assertIn("https://", task["requirements"][0])

    def test_declared_paths_inside_scope(self) -> None:
        task = self._normalize(
            requirements=("Touch src/agent_loop/intake/errors.py and tests/a02/test_x.py",)
        )
        self.assertIn("src/agent_loop/intake/errors.py", task["requirements"][0])

    def test_record_binding_verified(self) -> None:
        record = make_manual_authorization_record(meta=self.meta, trusted=self.config)
        task = self._normalize(record=record)
        self.assertEqual(task["task_id"], record.task_id)

    def test_scope_order_is_bound_to_record(self) -> None:
        record = make_manual_authorization_record(meta=self.meta, trusted=self.config)
        task = self._normalize(record=record, authorization_scope=tuple(record.scope))
        self.assertEqual(task["repository"], REPO_FULL_NAME)


class NormalizeRejectTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.meta = make_manual_meta()

    def _normalize(self, **overrides) -> dict:
        arguments = {
            "issue_meta": self.meta,
            "trusted": self.config,
            "authorization_scope": DEFAULT_SCOPE,
            "title": TITLE,
            "requirements": REQUIREMENTS,
            "acceptance": ACCEPTANCE,
        }
        arguments.update(overrides)
        return normalize_manual_issue(**arguments)

    def test_bidi_and_zero_width_characters_rejected(self) -> None:
        for title in ("Fix \u202eevil", "Fix\u200b hidden", "zero\u2060width"):
            with self.subTest(title=title):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._normalize(title=title)

    def test_empty_title(self) -> None:
        for title in ("", "   ", "\x00\x01"):
            with self.subTest(title=title):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._normalize(title=title)

    def test_title_too_long(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(title="t" * 201)

    def test_title_type(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(title=42)

    def test_duplicate_requirements_after_cleanup(self) -> None:
        with expect_reason(IntakeReason.DUPLICATE_ITEM):
            self._normalize(requirements=("same requirement", "  same requirement  "))

    def test_duplicate_acceptance(self) -> None:
        with expect_reason(IntakeReason.DUPLICATE_ITEM):
            self._normalize(acceptance=("same", "same"))

    def test_too_many_items(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(requirements=tuple(f"requirement {index}" for index in range(41)))

    def test_item_too_long(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(requirements=("r" * 2001,))

    def test_empty_item_lists(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(requirements=())
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(acceptance=[])

    def test_item_list_type(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(requirements="one string")
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(acceptance=[1, 2])

    def test_empty_item_after_cleanup(self) -> None:
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._normalize(requirements=("\x00\x01",))

    def test_declared_path_outside_scope(self) -> None:
        with expect_reason(IntakeReason.SCOPE_DENIED):
            self._normalize(requirements=("Modify scripts/deploy.ps1",))

    def test_declared_path_outside_scope_in_acceptance(self) -> None:
        with expect_reason(IntakeReason.SCOPE_DENIED):
            self._normalize(acceptance=("Verify .github/workflows/ci.yml",))

    def test_declared_path_traversal_inside_scope_rejected(self) -> None:
        # A path that *starts* with an approved prefix but escapes it must be
        # rejected by the same validator require_scope uses.
        for path in (
            "src/agent_loop/intake/../../scripts/deploy.ps1",
            "src/agent_loop/intake/../secrets/keys.py",
            "src/agent_loop/intake/./x.py",
        ):
            with self.subTest(path=path):
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    self._normalize(requirements=(f"Touch {path}",))

    def test_path_diagnostics_never_interpolate_canary(self) -> None:
        canary = "CANARY-1d9c3ab0"
        error = None
        try:
            self._normalize(requirements=(f"Touch src/agent_loop/intake/../{canary}/x.py",))
        except IntakeError as exc:
            error = exc
        self.assertIsNotNone(error)
        self.assertIs(error.reason, IntakeReason.SCOPE_DENIED)
        self.assertNotIn(canary, str(error))
        self.assertNotIn(canary, repr(error))
        self.assertNotIn(canary, error.detail)

    def test_repository_mismatch(self) -> None:
        meta = make_manual_meta(issue=make_issue_metadata(repo_id=1))
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            self._normalize(issue_meta=meta)
        meta = make_manual_meta(issue=make_issue_metadata(repo_full_name="Example/Other"))
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            self._normalize(issue_meta=meta)

    def test_untrusted_author(self) -> None:
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            self._normalize(issue_meta=make_manual_meta(issue=make_issue_metadata(actor_id=12345)))

    def test_scanner_author_uses_other_path(self) -> None:
        meta = make_manual_meta(
            issue=make_issue_metadata(actor_id=SCANNER_RUNNER_ACTOR_ID, login="github-actions[bot]")
        )
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            self._normalize(issue_meta=meta)

    def test_closed_issue_rejected(self) -> None:
        meta = make_manual_meta(issue=make_issue_metadata(state="closed"))
        with expect_reason(IntakeReason.ISSUE_NOT_OPEN):
            self._normalize(issue_meta=meta)

    def test_invalid_scope(self) -> None:
        with expect_reason(IntakeReason.SCOPE_INVALID):
            self._normalize(authorization_scope=("../escape",))

    def test_type_guards(self) -> None:
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            self._normalize(issue_meta={"issue": {}})
        with expect_reason(IntakeReason.CONFIG_INVALID):
            self._normalize(trusted={"repo_id": REPO_ID})

    def test_record_binding_mismatches(self) -> None:
        record = make_manual_authorization_record(meta=self.meta, trusted=self.config)
        cases = {
            "body_digest": replace(record, body_sha256="0" * 64),
            "task_id": replace(record, task_id="task-" + "1" * 64),
            "revoked": replace(record, revoked_at=1.0),
            "scope": replace(record, scope=("src",)),
            "actor": replace(record, actor_id=SECOND_MAINTAINER_ACTOR_ID),
            "policy": replace(record, policy_revision=9),
            "issue_number": replace(record, issue_number=99),
            "repo_id": replace(record, repo_id=1),
        }
        expected = {
            "body_digest": IntakeReason.DIGEST_MISMATCH,
            "task_id": IntakeReason.TASK_ID_MISMATCH,
            "revoked": IntakeReason.AUTHORIZATION_REVOKED,
            "scope": IntakeReason.SCOPE_DENIED,
            "actor": IntakeReason.AUTHOR_NOT_TRUSTED,
            "policy": IntakeReason.AUTHORIZATION_STALE,
            "issue_number": IntakeReason.HISTORY_DRIFT,
            "repo_id": IntakeReason.REPOSITORY_MISMATCH,
        }
        for name, broken in cases.items():
            with self.subTest(case=name):
                with expect_reason(expected[name]):
                    self._normalize(record=broken)

    def test_record_type(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self._normalize(record="record")


class ManualIssueMetaTest(unittest.TestCase):
    def test_invalid_task_type(self) -> None:
        for task_type in ("upstream.port", "unknown", ""):
            with self.subTest(task_type=task_type):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    make_manual_meta(task_type=task_type)

    def test_invalid_priority(self) -> None:
        for priority in ("P9", "high", ""):
            with self.subTest(priority=priority):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    make_manual_meta(priority_hint=priority)

    def test_invalid_body_digest(self) -> None:
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            ManualIssueMeta(issue=make_issue_metadata(), body_sha256="not-a-digest")

    def test_invalid_issue_type(self) -> None:
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            ManualIssueMeta(issue={"repo_id": REPO_ID}, body_sha256=digest("x"))  # type: ignore[arg-type]

    def test_meta_is_frozen(self) -> None:
        meta = make_manual_meta()
        with self.assertRaises(Exception):
            meta.body_sha256 = "0" * 64  # type: ignore[misc]

    def test_body_digest_bound_to_raw_bytes(self) -> None:
        meta = make_manual_meta(body="synthetic request\n")
        self.assertEqual(meta.body_sha256, digest("synthetic request\n"))
        self.assertNotEqual(meta.body_sha256, digest("synthetic request"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
