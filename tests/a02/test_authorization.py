"""A02 authorization tests: ledger CAS, evaluation, revocation and scope."""

from __future__ import annotations

import unittest

from agent_loop.intake.authorization import (
    AuthorizationLedger,
    AuthorizationRecord,
    LedgerKey,
    MemoryLedger,
    authorization_key,
    authorize,
    evaluate,
    require_scope,
    scope_covers,
    scope_denial,
    validate_scope,
)
from agent_loop.intake.errors import IntakeError, IntakeReason, LedgerConflict

from .helpers import (
    DEFAULT_BODY,
    DEFAULT_SCOPE,
    REPO_ID,
    SCANNER_RUNNER_ACTOR_ID,
    expect_reason,
    fingerprint_for,
    make_authorization_record,
    make_edited_read,
    make_task,
    make_trusted_config,
)


class LedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = MemoryLedger()
        self.record = make_authorization_record()

    def test_append_then_latest(self) -> None:
        stored = self.ledger.append(self.record, None)
        self.assertIs(stored, self.record)
        self.assertEqual(self.ledger.latest(self.record.key), self.record)
        self.assertEqual(len(self.ledger.history(self.record.key)), 1)

    def test_latest_missing_key(self) -> None:
        self.assertIsNone(self.ledger.latest(LedgerKey(repo_id=REPO_ID, issue_number=99)))

    def test_append_with_none_when_history_exists(self) -> None:
        self.ledger.append(self.record, None)
        with self.assertRaises(LedgerConflict) as raised:
            self.ledger.append(make_authorization_record(authorization_revision=2), None)
        self.assertEqual(raised.exception.reason, IntakeReason.LEDGER_CONFLICT)

    def test_append_with_expected_revision_when_empty(self) -> None:
        with self.assertRaises(LedgerConflict):
            self.ledger.append(self.record, 1)

    def test_append_revision_must_increment_by_one(self) -> None:
        with self.assertRaises(LedgerConflict):
            self.ledger.append(make_authorization_record(authorization_revision=2), None)
        self.ledger.append(self.record, None)
        with self.assertRaises(LedgerConflict):
            self.ledger.append(make_authorization_record(authorization_revision=3), 1)

    def test_append_stale_expected_revision(self) -> None:
        self.ledger.append(self.record, None)
        second = make_authorization_record(
            fingerprint=fingerprint_for(make_edited_read(2, body=b"second body")),
            authorization_revision=2,
            issued_at=1.0,
        )
        self.ledger.append(second, 1)
        third = make_authorization_record(
            fingerprint=fingerprint_for(make_edited_read(2, body=b"third body")),
            authorization_revision=3,
            issued_at=2.0,
        )
        with self.assertRaises(LedgerConflict):
            self.ledger.append(third, 1)

    def test_append_duplicate_approval_rejected(self) -> None:
        self.ledger.append(self.record, None)
        duplicate = make_authorization_record(authorization_revision=2, issued_at=1.0)
        with self.assertRaises(LedgerConflict):
            self.ledger.append(duplicate, 1)

    def test_append_cannot_switch_task_id(self) -> None:
        self.ledger.append(self.record, None)
        other = make_authorization_record(task_id="task-" + "1" * 64, authorization_revision=2, issued_at=1.0)
        with self.assertRaises(LedgerConflict):
            self.ledger.append(other, 1)

    def test_revoke_bumps_revision_and_returns_revoked_record(self) -> None:
        self.ledger.append(self.record, None)
        revoked = self.ledger.revoke(self.record.key, 1, 5.0)
        self.assertTrue(revoked.is_revoked)
        self.assertEqual(revoked.authorization_revision, 2)
        self.assertEqual(revoked.revoked_at, 5.0)
        self.assertEqual(self.ledger.latest(self.record.key), revoked)
        self.assertEqual(len(self.ledger.history(self.record.key)), 2)

    def test_revoke_with_stale_revision(self) -> None:
        self.ledger.append(self.record, None)
        with self.assertRaises(LedgerConflict):
            self.ledger.revoke(self.record.key, 2, 5.0)

    def test_revoke_twice(self) -> None:
        self.ledger.append(self.record, None)
        self.ledger.revoke(self.record.key, 1, 5.0)
        with self.assertRaises(LedgerConflict):
            self.ledger.revoke(self.record.key, 2, 6.0)

    def test_revoke_unknown_key(self) -> None:
        with self.assertRaises(LedgerConflict):
            self.ledger.revoke(self.record.key, 1, 5.0)

    def test_revoke_before_issue_time(self) -> None:
        record = make_authorization_record(issued_at=10.0)
        self.ledger.append(record, None)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self.ledger.revoke(record.key, 1, 1.0)

    def test_type_guards(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            self.ledger.append({"not": "a record"}, None)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.LEDGER_INVALID):
            self.ledger.latest((REPO_ID, 7))  # type: ignore[arg-type]
        with expect_reason(IntakeReason.LEDGER_INVALID):
            self.ledger.revoke("key", 1, 5.0)  # type: ignore[arg-type]

    def test_ledger_protocol_shape(self) -> None:
        self.assertIsInstance(self.ledger, AuthorizationLedger)

    def test_key_and_authorization_key(self) -> None:
        self.assertEqual(authorization_key(self.record), LedgerKey(repo_id=REPO_ID, issue_number=7))
        self.assertEqual(self.record.key, authorization_key(self.record))


class DecisionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.task = make_task()
        self.read = make_edited_read(2)
        self.fingerprint = fingerprint_for(self.read)
        self.record = make_authorization_record(fingerprint=self.fingerprint)

    def test_allow_matching_record(self) -> None:
        decision = evaluate(self.record, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertTrue(decision.ok)
        self.assertIsNone(decision.reason)
        self.assertEqual(decision.authorization_revision, 1)
        self.assertIs(decision.require_ok(), self.record)

    def test_authorize_reads_ledger_head(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        decision = authorize(ledger, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertTrue(decision.ok)

    def test_missing_authorization(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_MISSING):
            authorize(MemoryLedger(), self.task, self.fingerprint, 0.0, trusted=self.config)

    def test_digest_mismatch(self) -> None:
        changed = fingerprint_for(make_edited_read(2, body=b"different body"))
        decision = evaluate(self.record, self.task, changed, 0.0, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "body_digest")
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            decision.require_ok()

    def test_edit_and_revert_rejected(self) -> None:
        # Same body bytes, one more edit: the old approval must not resurrect.
        reverted = fingerprint_for(make_edited_read(3, body=DEFAULT_BODY))
        self.assertEqual(reverted.body_sha256, self.fingerprint.body_sha256)
        decision = evaluate(self.record, self.task, reverted, 0.0, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "edit_ids")

    def test_revoked_record(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        ledger.revoke(self.record.key, 1, 1.0)
        decision = authorize(ledger, self.task, self.fingerprint, 2.0, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_REVOKED)
        with expect_reason(IntakeReason.AUTHORIZATION_REVOKED):
            decision.require_ok()

    def test_revocation_race_old_revision_append_conflicts(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        ledger.revoke(self.record.key, 1, 1.0)
        with self.assertRaises(LedgerConflict):
            ledger.append(make_authorization_record(authorization_revision=2, issued_at=1.0), 1)
        with self.assertRaises(LedgerConflict):
            ledger.append(make_authorization_record(authorization_revision=2, issued_at=1.0), None)

    def test_policy_revision_mismatch(self) -> None:
        decision = evaluate(
            self.record, self.task, self.fingerprint, 0.0, trusted=make_trusted_config(policy_revision=4)
        )
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "policy_revision")

    def test_stale_authorization_revision(self) -> None:
        decision = evaluate(
            self.record, self.task, self.fingerprint, 0.0, trusted=self.config, latest_revision=2
        )
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "revision_not_latest")

    def test_issued_in_future(self) -> None:
        record = make_authorization_record(fingerprint=self.fingerprint, issued_at=10.0)
        decision = evaluate(record, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "issued_at_in_future")

    def test_task_id_mismatch(self) -> None:
        task = make_task()
        task["task_id"] = "task-" + "0" * 64
        decision = evaluate(self.record, task, self.fingerprint, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.TASK_ID_MISMATCH)

    def test_record_repository_mismatch(self) -> None:
        record = make_authorization_record(fingerprint=self.fingerprint, repo_id=1)
        decision = evaluate(record, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)
        self.assertEqual(decision.detail, "record_repo_id")

    def test_task_repository_mismatch(self) -> None:
        decision = evaluate(
            self.record, make_task(target_repo="Example/Other"), self.fingerprint, 0.0, trusted=self.config
        )
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)

    def test_fingerprint_repository_mismatch(self) -> None:
        other = fingerprint_for(make_edited_read(2, repo_id=1))
        decision = evaluate(self.record, self.task, other, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)
        self.assertEqual(decision.detail, "fingerprint_repo_id")

    def test_issue_number_mismatch(self) -> None:
        other = fingerprint_for(make_edited_read(2, issue_number=99))
        decision = evaluate(self.record, self.task, other, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.HISTORY_DRIFT)
        self.assertEqual(decision.detail, "issue_number")

    def test_untrusted_record_actor(self) -> None:
        record = make_authorization_record(fingerprint=self.fingerprint, actor_id=12345)
        decision = evaluate(record, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertEqual(decision.detail, "record_actor")

    def test_scanner_actor_approval_allowed(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, actor_id=SCANNER_RUNNER_ACTOR_ID
        )
        decision = evaluate(record, self.task, self.fingerprint, 0.0, trusted=self.config)
        self.assertTrue(decision.ok)

    def test_forged_task_fields_rejected(self) -> None:
        task = make_task()
        task["upstream"]["to_sha"] = "d" * 40
        decision = evaluate(self.record, task, self.fingerprint, 0.0, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.TASK_ID_MISMATCH)
        self.assertEqual(decision.detail, "task_fields")

    def test_maintainer_task_allowed(self) -> None:
        manual_task = make_task(source="maintainer", task_type="feature", include_upstream=False)
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=manual_task["task_id"]
        )
        decision = evaluate(record, manual_task, self.fingerprint, 0.0, trusted=self.config)
        self.assertTrue(decision.ok)

    def test_invalid_arguments(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            evaluate({"not": "record"}, self.task, self.fingerprint, 0.0, trusted=self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.CONFIG_INVALID):
            evaluate(self.record, self.task, self.fingerprint, 0.0, trusted={})  # type: ignore[arg-type]
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            evaluate(self.record, self.task, "fingerprint", 0.0, trusted=self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            evaluate(self.record, "task", self.fingerprint, 0.0, trusted=self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            evaluate(self.record, self.task, self.fingerprint, float("nan"), trusted=self.config)

    def test_authorize_requires_ledger(self) -> None:
        with expect_reason(IntakeReason.LEDGER_INVALID):
            authorize(object(), self.task, self.fingerprint, 0.0, trusted=self.config)  # type: ignore[arg-type]


class ScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.record = make_authorization_record()

    def test_inside_scope(self) -> None:
        paths = require_scope(self.record, ["src/agent_loop/intake/errors.py", "tests/a02/test_x.py"])
        self.assertEqual(paths, ("src/agent_loop/intake/errors.py", "tests/a02/test_x.py"))
        self.assertTrue(scope_covers(self.record.scope, "src/agent_loop/intake"))
        self.assertIsNone(scope_denial(self.record.scope, "src/agent_loop/intake/deep/file.py"))

    def test_outside_scope(self) -> None:
        with expect_reason(IntakeReason.SCOPE_DENIED):
            require_scope(self.record, ["scripts/run.ps1"])
        self.assertEqual(scope_denial(self.record.scope, "scripts/run.ps1"), "outside_scope")

    def test_sibling_prefix_not_covered(self) -> None:
        record = make_authorization_record(scope=("src/foo",))
        self.assertFalse(scope_covers(record.scope, "src/foobar/file.py"))
        self.assertTrue(scope_covers(record.scope, "src/foo/file.py"))

    def test_traversal_and_absolute_paths(self) -> None:
        for path in (
            "src/../etc/passwd",
            "/etc/passwd",
            "C:/Windows/system32",
            "src\\agent_loop\\x.py",
            "src//agent_loop",
            "src/agent_loop/",
            "",
            "src/agent_loop/./x.py",
        ):
            with self.subTest(path=path):
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    require_scope(self.record, [path])

    def test_case_ambiguity(self) -> None:
        record = make_authorization_record(scope=("Src/Agent_Loop",))
        self.assertIsNone(scope_denial(record.scope, "Src/Agent_Loop/file.py"))
        with expect_reason(IntakeReason.SCOPE_DENIED):
            require_scope(record, ["src/agent_loop/file.py"])
        self.assertEqual(scope_denial(record.scope, "src/agent_loop/file.py"), "case_ambiguity")

    def test_evaluate_denies_out_of_scope_paths(self) -> None:
        config = make_trusted_config()
        task = make_task()
        fingerprint = fingerprint_for(make_edited_read(2))
        record = make_authorization_record(fingerprint=fingerprint)
        decision = evaluate(record, task, fingerprint, 0.0, trusted=config, paths=["scripts/run.ps1"])
        self.assertIs(decision.reason, IntakeReason.SCOPE_DENIED)
        allowed = evaluate(
            record, task, fingerprint, 0.0, trusted=config, paths=["src/agent_loop/intake/errors.py"]
        )
        self.assertTrue(allowed.ok)

    def test_evaluate_returns_decision_for_malformed_paths(self) -> None:
        config = make_trusted_config()
        task = make_task()
        fingerprint = fingerprint_for(make_edited_read(2))
        record = make_authorization_record(fingerprint=fingerprint)
        for path in ("../escape", "/absolute/path", "src/./file.py", "C:/Windows/x"):
            with self.subTest(path=path):
                decision = evaluate(record, task, fingerprint, 0.0, trusted=config, paths=[path])
                self.assertFalse(decision.ok)
                self.assertIs(decision.reason, IntakeReason.SCOPE_DENIED)

    def test_validate_scope_rejections(self) -> None:
        for scope in (
            (),
            ("/absolute",),
            ("../escape",),
            ("trailing/",),
            ("a//b",),
            ("",),
            ("with\x00control",),
            ("duplicate", "Duplicate"),
        ):
            with self.subTest(scope=scope):
                with expect_reason(IntakeReason.SCOPE_INVALID):
                    validate_scope(scope)

    def test_scope_normalized_to_tuple(self) -> None:
        self.assertEqual(validate_scope(["src"]), ("src",))

    def test_record_with_invalid_scope(self) -> None:
        with expect_reason(IntakeReason.SCOPE_INVALID):
            make_authorization_record(scope=("../etc",))
        with expect_reason(IntakeReason.SCOPE_INVALID):
            make_authorization_record(scope=())


class RecordValidationTest(unittest.TestCase):
    def test_invalid_task_id(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(task_id="not-a-task-id")

    def test_invalid_body_digest(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(body_sha256="not-a-digest")

    def test_duplicate_edit_ids(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(edit_ids=("edit-1", "edit-1"))

    def test_invalid_edit_id(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(edit_ids=("edit\n1",))

    def test_revoked_before_issued(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(issued_at=10.0, revoked_at=1.0)

    def test_negative_issued_at(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(issued_at=-1.0)

    def test_invalid_revision_and_actor(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(authorization_revision=0)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(actor_id=0)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(repo_id=0)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(issue_number=0)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            make_authorization_record(policy_revision=0)

    def test_record_is_immutable(self) -> None:
        record = make_authorization_record()
        with self.assertRaises(Exception):
            record.body_sha256 = "0" * 64  # type: ignore[misc]
        self.assertIsInstance(record, AuthorizationRecord)


class ReapprovalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.task = make_task()
        self.fingerprint = fingerprint_for(make_edited_read(2))
        self.record = make_authorization_record(fingerprint=self.fingerprint)
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_reapproval_after_revocation(self) -> None:
        revoked = self.ledger.revoke(self.record.key, 1, 1.0)
        self.assertEqual(revoked.authorization_revision, 2)
        fresh = make_authorization_record(
            fingerprint=self.fingerprint, authorization_revision=3, issued_at=2.0
        )
        self.ledger.append(fresh, 2)
        decision = authorize(self.ledger, self.task, self.fingerprint, 3.0, trusted=self.config)
        self.assertTrue(decision.ok)
        self.assertEqual(decision.authorization_revision, 3)

    def test_reapproval_after_body_change(self) -> None:
        changed_read = make_edited_read(3, body=b"updated body")
        changed = fingerprint_for(changed_read)
        updated = make_authorization_record(
            fingerprint=changed, authorization_revision=3, issued_at=1.0
        )
        # A new approval is a new revision; the old record must be replaced.
        self.ledger.revoke(self.record.key, 1, 1.0)
        self.ledger.append(updated, 2)
        allowed = authorize(self.ledger, self.task, changed, 2.0, trusted=self.config)
        self.assertTrue(allowed.ok)
        stale = evaluate(self.record, self.task, changed, 2.0, trusted=self.config)
        self.assertIs(stale.reason, IntakeReason.DIGEST_MISMATCH)

    def test_append_after_revocation_requires_current_revision(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        with self.assertRaises(LedgerConflict):
            self.ledger.append(
                make_authorization_record(
                    fingerprint=self.fingerprint, authorization_revision=2, issued_at=2.0
                ),
                1,
            )

    def test_reapproval_with_same_binding_after_revocation_is_allowed(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        blocked = authorize(self.ledger, self.task, self.fingerprint, 2.0, trusted=self.config)
        self.assertIs(blocked.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint, authorization_revision=3, issued_at=2.0
            ),
            2,
        )
        decision = authorize(self.ledger, self.task, self.fingerprint, 2.5, trusted=self.config)
        self.assertTrue(decision.ok)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
