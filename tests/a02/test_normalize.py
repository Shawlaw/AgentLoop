"""A02 manual-Issue tests: preparation only, body-derived execution, full flow."""

from __future__ import annotations

import unittest

from agent_loop.intake.authorization import MemoryLedger, authorize, verify_task_from_body
from agent_loop.intake.envelope import MAX_BODY_BYTES, parse_issue_body
from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.normalize import (
    MANUAL_TASK_TYPES,
    PRIORITY_HINTS,
    PreparedManualTask,
    prepare_manual_task,
    render_manual_issue_body,
)
from agent_loop.intake.schemas import validate_task

from .helpers import (
    DEFAULT_SCOPE,
    ISSUE_NUMBER,
    MAINTAINER_ACTOR_ID,
    REPO_FULL_NAME,
    SCANNER_RUNNER_ACTOR_ID,
    expect_reason,
    fingerprint_for,
    make_edited_read,
    make_envelope_body,
    make_issue_metadata,
    make_manual_authorization_record,
    make_prepared_manual,
    make_task,
    make_trusted_config,
    verify_manual_body,
)


class PrepareManualTaskTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.meta = make_issue_metadata()

    def _prepare(self, **overrides):  # noqa: ANN003, ANN201
        kwargs = {
            "issue_meta": self.meta,
            "trusted": self.config,
            "authorization_scope": DEFAULT_SCOPE,
            "title": "Add synthetic endpoint",
            "requirements": ["Add the endpoint in src/agent_loop/intake/extra.py"],
            "acceptance": ["Tests cover the endpoint in tests/a02"],
        }
        kwargs.update(overrides)
        return prepare_manual_task(**kwargs)

    def test_valid_preparation(self) -> None:
        prepared = self._prepare()
        self.assertIsInstance(prepared, PreparedManualTask)
        task = dict(prepared.task)
        self.assertEqual(task["source"], "maintainer")
        self.assertEqual(task["repository"], REPO_FULL_NAME)
        self.assertTrue(task["task_id"].startswith("task-"))
        self.assertEqual(len(task["task_id"]), 69)
        self.assertEqual(task["schema_version"], "1.0.0")
        self.assertEqual(task["requirements"], ["Add the endpoint in src/agent_loop/intake/extra.py"])
        validate_task(task)
        parsed = parse_issue_body(prepared.body)
        self.assertEqual(parsed.payload, task)

    def test_prepared_task_is_read_only(self) -> None:
        prepared = self._prepare()
        with self.assertRaises(TypeError):
            prepared.task["title"] = "other"  # type: ignore[index]
        with self.assertRaises(Exception):
            prepared.task = {}  # type: ignore[misc]

    def test_task_types_and_priorities(self) -> None:
        for task_type in sorted(MANUAL_TASK_TYPES):
            with self.subTest(task_type=task_type):
                self.assertEqual(dict(self._prepare(task_type=task_type).task)["type"], task_type)
        for priority in sorted(PRIORITY_HINTS):
            with self.subTest(priority=priority):
                self.assertEqual(
                    dict(self._prepare(priority_hint=priority).task)["priority_hint"], priority
                )
        for task_type in ("merge", "", "Feature "):
            with self.subTest(task_type=task_type):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._prepare(task_type=task_type)
        for priority in ("P5", "high", ""):
            with self.subTest(priority=priority):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._prepare(priority_hint=priority)

    def test_issue_author_must_be_maintainer(self) -> None:
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            self._prepare(issue_meta=make_issue_metadata(actor_id=12345))
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            self._prepare(
                issue_meta=make_issue_metadata(
                    actor_id=SCANNER_RUNNER_ACTOR_ID, login="github-actions[bot]"
                )
            )

    def test_closed_issue_rejected(self) -> None:
        with expect_reason(IntakeReason.ISSUE_NOT_OPEN):
            self._prepare(issue_meta=make_issue_metadata(state="closed"))

    def test_repository_mismatch_rejected(self) -> None:
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            self._prepare(issue_meta=make_issue_metadata(repo_id=1))

    def test_title_validation(self) -> None:
        for title in ("", "   ", None, 42, ["title"]):
            with self.subTest(title=title):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._prepare(title=title)
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._prepare(title="x" * 201)
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._prepare(title="invisible\u200bcharacter")
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._prepare(title="bidi\u202eoverride")
        # Control characters are normalised to spaces rather than rejected.
        prepared = self._prepare(title="tab\tseparated")
        self.assertEqual(dict(prepared.task)["title"], "tab separated")

    def test_list_validation(self) -> None:
        for requirements in ((), [], "single string"):
            with self.subTest(requirements=requirements):
                with expect_reason(IntakeReason.FIELD_INVALID):
                    self._prepare(requirements=requirements)
        with self.subTest(requirements=("dup", "dup")):
            with expect_reason(IntakeReason.DUPLICATE_ITEM):
                self._prepare(requirements=("dup", "dup"))
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._prepare(requirements=[f"item {i}" for i in range(41)])
        with expect_reason(IntakeReason.FIELD_INVALID):
            self._prepare(requirements=["x" * 2_001])

    def test_scalar_scope_rejected(self) -> None:
        for scope in ("src", b"src", {"src": True}):
            with self.subTest(scope=scope):
                with expect_reason(IntakeReason.SCOPE_INVALID):
                    self._prepare(authorization_scope=scope)

    def test_scope_entries_validated(self) -> None:
        with expect_reason(IntakeReason.SCOPE_INVALID):
            self._prepare(authorization_scope=("/absolute",))
        with expect_reason(IntakeReason.SCOPE_INVALID):
            self._prepare(authorization_scope=())

    def test_absolute_and_windows_declarations_rejected(self) -> None:
        for requirement in (
            "write to /etc/passwd",
            "edit C:\\Windows\\system32\\drivers",
            "use \\\\server\\share\\file.py",
        ):
            with self.subTest(requirement=requirement):
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    self._prepare(requirements=[requirement])

    def test_extensionless_out_of_scope_declaration_rejected(self) -> None:
        with expect_reason(IntakeReason.SCOPE_DENIED):
            self._prepare(requirements=["run scripts/deploy now"])
        with expect_reason(IntakeReason.SCOPE_DENIED):
            self._prepare(acceptance=["verify release/bin"])

    def test_traversal_inside_scope_prefix_rejected(self) -> None:
        for requirement in (
            "update src/agent_loop/intake/../secrets.py",
            "update src/agent_loop/./intake/x.py",
            "update src/agent_loop/intake//x.py",
        ):
            with self.subTest(requirement=requirement):
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    self._prepare(requirements=[requirement])

    def test_punctuated_in_scope_declaration_accepted(self) -> None:
        prepared = self._prepare(
            requirements=["update (src/agent_loop/intake/errors.py), then tests/a02"]
        )
        self.assertEqual(
            dict(prepared.task)["requirements"],
            ["update (src/agent_loop/intake/errors.py), then tests/a02"],
        )

    def test_urls_are_not_scope_declarations(self) -> None:
        prepared = self._prepare(
            requirements=["see https://example.com/docs/guide for the protocol"]
        )
        self.assertIn("https://example.com/docs/guide", dict(prepared.task)["requirements"][0])

    def test_title_path_declaration_validated(self) -> None:
        with expect_reason(IntakeReason.SCOPE_DENIED):
            self._prepare(title="Fix scripts/deploy")

    def test_reserved_marker_text_rejected(self) -> None:
        cases = (
            {"title": "add <!-- issue-task:v1 --> block"},
            {"requirements": ["use <!-- issue-task --> here"]},
            {"acceptance": ["see <!-- ISSUE-TASK --> docs"]},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(IntakeError) as ctx:
                    self._prepare(**overrides)
                self.assertIs(ctx.exception.reason, IntakeReason.FIELD_INVALID)
                self.assertEqual(ctx.exception.detail, "rendered_body_invalid")

    def test_invalid_unicode_rejected(self) -> None:
        with self.assertRaises(IntakeError) as ctx:
            self._prepare(title="bad \ud800 title")
        self.assertEqual(ctx.exception.detail, "title_encoding")
        with self.assertRaises(IntakeError) as ctx:
            self._prepare(requirements=["bad \udfff item"])
        self.assertEqual(ctx.exception.detail, "requirements_0_encoding")

    def test_rendered_body_byte_boundary(self) -> None:
        def items(count: int) -> list[str]:
            return [f"{index:03d}-" + "a" * 1_996 for index in range(count)]

        prepared = self._prepare(requirements=items(30), acceptance=["ok"])
        self.assertLessEqual(len(prepared.body), MAX_BODY_BYTES)
        parsed = parse_issue_body(prepared.body)
        self.assertEqual(parsed.payload["requirements"], items(30))
        self.assertEqual(parsed.payload, dict(prepared.task))

        with self.assertRaises(IntakeError) as ctx:
            self._prepare(requirements=items(40), acceptance=["ok"])
        self.assertIs(ctx.exception.reason, IntakeReason.FIELD_INVALID)
        self.assertEqual(ctx.exception.detail, "body_too_large")

    def test_unicode_round_trip(self) -> None:
        title = "\u6dfb\u52a0\u7aef\u70b9 \u2014 emoji \U0001f600"
        requirements = ["\u4f7f\u7528 src/agent_loop/intake/extra.py"]
        acceptance = ["\u6d4b\u8bd5\u8986\u76d6 tests/a02"]
        prepared = self._prepare(
            title=title, requirements=requirements, acceptance=acceptance
        )
        self.assertLessEqual(len(prepared.body), MAX_BODY_BYTES)
        parsed = parse_issue_body(prepared.body)
        self.assertEqual(parsed.payload["title"], title)
        self.assertEqual(parsed.payload["requirements"], requirements)
        self.assertEqual(parsed.payload["acceptance"], acceptance)
        prepared.body.decode("utf-8")

    def test_render_accepts_prepared_mapping_proxy(self) -> None:
        prepared = self._prepare()
        rendered = render_manual_issue_body(prepared.task)
        self.assertEqual(rendered, prepared.body)
        self.assertEqual(parse_issue_body(rendered).payload, dict(prepared.task))

    def test_render_malformed_inputs(self) -> None:
        from unittest import mock

        class ExplodingJson:
            @staticmethod
            def dumps(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
                raise TypeError("boom")

        with mock.patch("agent_loop.intake.normalize.json", ExplodingJson):
            with self.assertRaises(IntakeError) as ctx:
                render_manual_issue_body(make_task())
        self.assertEqual(ctx.exception.detail, "task_serialization")

        missing = make_task()
        missing.pop("title")
        with self.assertRaises(IntakeError) as ctx:
            render_manual_issue_body(missing)
        self.assertIs(ctx.exception.reason, IntakeReason.SCHEMA_INVALID)

        reserved = make_task()
        reserved["title"] = "add <!-- issue-task --> block"
        with self.assertRaises(IntakeError) as ctx:
            render_manual_issue_body(reserved)
        self.assertEqual(ctx.exception.detail, "rendered_body_invalid")

        oversized = make_task()
        oversized["requirements"] = [
            f"{index:03d}-" + "a" * 1_996 for index in range(40)
        ]
        with self.assertRaises(IntakeError) as ctx:
            render_manual_issue_body(oversized)
        self.assertEqual(ctx.exception.detail, "body_too_large")

    def test_render_conversion_failure_translated(self) -> None:
        from collections.abc import Mapping

        canary = "CANARY-CONVERT-R6"

        class ExplodingMapping(Mapping):
            def __getitem__(self, key):  # noqa: ANN001
                raise RuntimeError(canary)

            def __iter__(self):  # noqa: ANN204
                raise RuntimeError(canary)

            def __len__(self) -> int:
                return 1

            def keys(self):  # noqa: ANN201
                raise RuntimeError(canary)

        with self.assertRaises(IntakeError) as ctx:
            render_manual_issue_body(ExplodingMapping())
        self.assertIs(ctx.exception.reason, IntakeReason.FIELD_INVALID)
        self.assertEqual(ctx.exception.detail, "task_conversion")
        self.assertNotIn(canary, str(ctx.exception))

    def test_render_utf8_encoding_failure_translated(self) -> None:
        task = make_task()
        task["title"] = "lone surrogate \ud800"
        with self.assertRaises(IntakeError) as ctx:
            render_manual_issue_body(task)
        self.assertIs(ctx.exception.reason, IntakeReason.FIELD_INVALID)
        self.assertEqual(ctx.exception.detail, "body_encoding")

    def test_render_requires_valid_task(self) -> None:
        task = make_task()
        task["allow_merge"] = True
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            render_manual_issue_body(task)
        with expect_reason(IntakeReason.FIELD_INVALID):
            render_manual_issue_body("not a task")  # type: ignore[arg-type]

    def test_removed_pre_approval_normalizer(self) -> None:
        import agent_loop.intake.normalize as normalize_module

        self.assertFalse(hasattr(normalize_module, "normalize_manual_issue"))
        self.assertFalse(hasattr(normalize_module, "ManualIssueMeta"))


class FullManualFlowTest(unittest.TestCase):
    """R2-03: executable fields derive from the approved body bytes only."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.meta = make_issue_metadata()
        self.prepared = make_prepared_manual(trusted=self.config, issue_meta=self.meta)
        self.read = make_edited_read(2, body=self.prepared.body)
        self.fingerprint = fingerprint_for(self.read)
        self.verified = verify_task_from_body(self.prepared.body, self.fingerprint, self.config)
        self.record = make_manual_authorization_record(
            prepared=self.prepared,
            fingerprint=self.fingerprint,
            trusted=self.config,
            issue_meta=self.meta,
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def _authorize(self, **overrides):  # noqa: ANN003, ANN201
        kwargs = {
            "verified": self.verified,
            "fingerprint": self.fingerprint,
            "issue_meta": self.meta,
            "trusted": self.config,
            "now": 0.0,
        }
        kwargs.update(overrides)
        return authorize(self.ledger, **kwargs)

    def test_complete_manual_flow_allowed(self) -> None:
        decision = self._authorize()
        self.assertTrue(decision.ok)
        self.assertEqual(decision.record.task_id, self.prepared.task["task_id"])
        self.assertEqual(self.verified.source, "maintainer")

    def test_task_fields_come_from_body(self) -> None:
        self.assertEqual(self.verified.task_id, self.prepared.task["task_id"])
        self.assertEqual(dict(self.verified.task)["title"], self.prepared.task["title"])
        self.assertEqual(
            tuple(dict(self.verified.task)["requirements"]),
            tuple(self.prepared.task["requirements"]),
        )

    def test_substituted_title_body_rejected(self) -> None:
        substituted = make_envelope_body(
            {**dict(self.prepared.task), "title": "Substituted title"}
        )
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            verify_task_from_body(substituted, self.fingerprint, self.config)

    def test_independently_supplied_fields_not_authorizable(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self._authorize(verified=dict(self.prepared.task))
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self._authorize(verified=self.prepared)

    def test_draft_rejected_by_execution_gate(self) -> None:
        # A prepared draft is preparation only: it carries no execution authority.
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self._authorize(verified=self.prepared.task)

    def test_record_bound_to_body_digest(self) -> None:
        other_body = make_envelope_body(
            {**dict(self.prepared.task), "acceptance": ["Different acceptance"]}
        )
        other_fingerprint = fingerprint_for(make_edited_read(2, body=other_body))
        other_verified = verify_task_from_body(other_body, other_fingerprint, self.config)
        decision = self._authorize(
            verified=other_verified, fingerprint=other_fingerprint
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)

    def test_record_task_id_must_match_body_task(self) -> None:
        ledger = MemoryLedger()
        ledger.append(
            make_manual_authorization_record(
                prepared=self.prepared,
                fingerprint=self.fingerprint,
                trusted=self.config,
                issue_meta=self.meta,
                task_id="task-" + "0" * 64,
            ),
            None,
        )
        self.ledger = ledger
        decision = self._authorize()
        self.assertIs(decision.reason, IntakeReason.TASK_ID_MISMATCH)

    def test_prepared_body_renders_valid_envelope(self) -> None:
        parsed = parse_issue_body(self.prepared.body)
        self.assertTrue(parsed.display_text == "")
        self.assertEqual(parsed.payload["task_id"], self.prepared.task["task_id"])
        self.assertEqual(parsed.body_sha256, self.fingerprint.body_sha256)


class ManualFlowRejectionTest(unittest.TestCase):
    def test_untrusted_author_end_to_end(self) -> None:
        config = make_trusted_config()
        prepared = make_prepared_manual(trusted=config)
        fingerprint = fingerprint_for(make_edited_read(2, body=prepared.body))
        verified = verify_task_from_body(prepared.body, fingerprint, config)
        record = make_manual_authorization_record(
            prepared=prepared,
            fingerprint=fingerprint,
            trusted=config,
            issue_meta=make_issue_metadata(),
        )
        ledger = MemoryLedger()
        ledger.append(record, None)
        decision = authorize(
            ledger,
            verified=verified,
            fingerprint=fingerprint,
            issue_meta=make_issue_metadata(actor_id=12345, login="random"),
            trusted=config,
            now=0.0,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
