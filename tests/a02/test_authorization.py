"""A02 authorization tests: verified-task gate, ledger CAS, scanner provenance, scope."""

from __future__ import annotations

import unittest

from agent_loop.intake.authorization import (
    AuthorizationLedger,
    AuthorizationRecord,
    LedgerKey,
    MemoryLedger,
    VerifiedTask,
    authorization_key,
    authorize,
    evaluate,
    require_scope,
    scope_covers,
    scope_denial,
    validate_requested_path,
    validate_scope,
    verify_task_from_body,
)
from agent_loop.intake.errors import IntakeReason, LedgerConflict

from .helpers import (
    REPO_FULL_NAME,
    REPO_ID,
    SCANNER_RUNNER_ACTOR_ID,
    expect_reason,
    fingerprint_for,
    make_authorization_record,
    make_body,
    make_bundle,
    make_edited_read,
    make_scanner_provenance_for,
    make_task,
    make_trusted_config,
)


def _decide(
    record,
    verified,
    fingerprint,
    *,
    head=1,
    trusted=None,
    paths=(),
    provenance=None,
    now=0.0,
):
    return evaluate(
        record,
        verified,
        fingerprint,
        now,
        trusted=trusted if trusted is not None else make_trusted_config(),
        ledger_head_revision=head,
        scanner_provenance=provenance,
        paths=paths,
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
        with self.assertRaises(LedgerConflict):
            self.ledger.append(make_authorization_record(authorization_revision=2), None)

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
        duplicate = make_authorization_record(
            fingerprint=None, authorization_revision=2, issued_at=1.0
        )
        with self.assertRaises(LedgerConflict):
            self.ledger.append(duplicate, 1)

    def test_append_cannot_switch_task_id(self) -> None:
        self.ledger.append(self.record, None)
        other = make_authorization_record(
            task_id="task-" + "1" * 64, authorization_revision=2, issued_at=1.0
        )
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


class VerifiedTaskTest(unittest.TestCase):
    """A02-01: the authorization gate only consumes tasks derived from the body."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.task = make_task()
        self.body = make_body(self.task)
        self.verified, self.fingerprint = make_bundle(
            task=self.task, body=self.body, trusted=self.config
        )

    def test_factory_derives_task_from_body(self) -> None:
        self.assertEqual(self.verified.task_id, self.task["task_id"])
        self.assertEqual(self.verified.body_sha256, self.fingerprint.body_sha256)
        self.assertEqual(self.verified.source, "upstream-sync")
        self.assertEqual(self.verified.repo_full_name, REPO_FULL_NAME)
        self.assertEqual(self.verified.issue_number, self.fingerprint.issue_number)
        self.assertIsInstance(self.verified, VerifiedTask)

    def test_body_digest_must_match_fingerprint(self) -> None:
        other_read = make_edited_read(2, body=b"completely different body")
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            verify_task_from_body(self.body, fingerprint_for(other_read), self.config)

    def test_repository_mismatch_rejected(self) -> None:
        other_task = make_task(target_repo="Example/Other")
        body = make_body(other_task)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            verify_task_from_body(
                body, fingerprint_for(make_edited_read(2, body=body)), self.config
            )

    def test_upstream_not_allowlisted(self) -> None:
        for overrides in (
            {"upstream_repo": "Example/OtherUpstream"},
            {"from_sha": "d" * 40},
            {"to_sha": "e" * 40, "commits": ("e" * 40,)},
        ):
            task = make_task(**overrides)
            body = make_body(task)
            with self.subTest(fields=tuple(overrides)):
                with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
                    verify_task_from_body(
                        body, fingerprint_for(make_edited_read(2, body=body)), self.config
                    )

    def test_invalid_task_schema_rejected(self) -> None:
        task = make_task()
        task["allow_merge"] = True
        body = make_body(task)
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            verify_task_from_body(body, fingerprint_for(make_edited_read(2, body=body)), self.config)

    def test_unknown_schema_version_rejected(self) -> None:
        task = make_task()
        task["schema_version"] = "2.0.0"
        body = make_body(task)
        with expect_reason(IntakeReason.SCHEMA_UNKNOWN_VERSION):
            verify_task_from_body(body, fingerprint_for(make_edited_read(2, body=body)), self.config)

    def test_forged_upstream_task_id_rejected(self) -> None:
        task = make_task()
        task["upstream"]["to_sha"] = "d" * 40
        body = make_body(task)
        with expect_reason(IntakeReason.TASK_ID_MISMATCH):
            verify_task_from_body(body, fingerprint_for(make_edited_read(2, body=body)), self.config)

    def test_maintainer_task_id_must_match_issue(self) -> None:
        manual = make_task(source="maintainer", task_type="feature", include_upstream=False)
        body = make_body(manual)
        verified = verify_task_from_body(
            body, fingerprint_for(make_edited_read(2, body=body)), self.config
        )
        self.assertEqual(verified.source, "maintainer")
        self.assertEqual(verified.task_id, manual["task_id"])
        wrong = dict(manual)
        wrong["task_id"] = "task-" + "0" * 64
        bad_body = make_body(wrong)
        with expect_reason(IntakeReason.TASK_ID_MISMATCH):
            verify_task_from_body(
                bad_body, fingerprint_for(make_edited_read(2, body=bad_body)), self.config
            )

    def test_repository_name_mismatch_for_manual_task(self) -> None:
        manual = make_task(
            source="maintainer", task_type="feature", include_upstream=False
        )
        # Maintainer IDs are derived from the trusted repo id + Issue number, so
        # the factory still validates the repository field.
        tampered = dict(manual)
        tampered["repository"] = "Example/Other"
        body = make_body(tampered)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            verify_task_from_body(
                body, fingerprint_for(make_edited_read(2, body=body)), self.config
            )

    def test_direct_construction_rejected(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            VerifiedTask(
                task=self.task,
                body_sha256=self.fingerprint.body_sha256,
                task_id=self.task["task_id"],
                source="upstream-sync",
                repo_full_name=REPO_FULL_NAME,
                issue_number=7,
            )

    def test_bad_inputs(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            verify_task_from_body("body", self.fingerprint, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            verify_task_from_body(self.body, {"fingerprint": 1}, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.CONFIG_INVALID):
            verify_task_from_body(self.body, self.fingerprint, {})  # type: ignore[arg-type]

    def test_fingerprint_repo_must_match_trusted(self) -> None:
        other_read = make_edited_read(2, body=self.body, repo_id=1)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            verify_task_from_body(self.body, fingerprint_for(other_read), self.config)


class DecisionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.task = make_task()
        self.body = make_body(self.task)
        self.verified, self.fingerprint = make_bundle(
            task=self.task, body=self.body, trusted=self.config
        )
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )

    def test_allow_verified_task(self) -> None:
        decision = _decide(self.record, self.verified, self.fingerprint, trusted=self.config)
        self.assertTrue(decision.ok)
        self.assertIsNone(decision.reason)
        self.assertEqual(decision.authorization_revision, 1)
        self.assertIs(decision.require_ok(), self.record)

    def test_authorize_reads_ledger_head(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        decision = authorize(
            ledger, self.verified, self.fingerprint, 0.0, trusted=self.config
        )
        self.assertTrue(decision.ok)

    def test_missing_authorization(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_MISSING):
            authorize(MemoryLedger(), self.verified, self.fingerprint, 0.0, trusted=self.config)

    def test_raw_mapping_rejected(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            _decide(self.record, dict(self.task), self.fingerprint, trusted=self.config)
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            authorize(
                MemoryLedger(), dict(self.task), self.fingerprint, 0.0, trusted=self.config  # type: ignore[arg-type]
            )

    def test_task_substitution_rejected(self) -> None:
        # Verified task came from body A; the fingerprint attests body B.
        other_body = make_body(make_task(title="Other task"))
        other_fingerprint = fingerprint_for(make_edited_read(2, body=other_body))
        other_record = make_authorization_record(
            fingerprint=other_fingerprint, task_id=self.verified.task_id
        )
        decision = _decide(
            other_record, self.verified, other_fingerprint, trusted=self.config
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "task_body_digest")

    def test_ledger_head_revision_required(self) -> None:
        with self.assertRaises(TypeError):
            evaluate(  # type: ignore[call-arg]
                self.record,
                self.verified,
                self.fingerprint,
                0.0,
                trusted=self.config,
            )

    def test_malformed_ledger_head_rejected(self) -> None:
        for value in (None, "1", 0, -1, True, 1.5):
            with self.subTest(value=value):
                with expect_reason(IntakeReason.AUTHORIZATION_STALE):
                    evaluate(
                        self.record,
                        self.verified,
                        self.fingerprint,
                        0.0,
                        trusted=self.config,
                        ledger_head_revision=value,  # type: ignore[arg-type]
                    )

    def test_retained_record_after_ledger_revoke_rejected(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        ledger.revoke(self.record.key, 1, 1.0)
        # The caller retained the old record object; the ledger head is now 2.
        decision = evaluate(
            self.record,
            self.verified,
            self.fingerprint,
            2.0,
            trusted=self.config,
            ledger_head_revision=2,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "revision_not_latest")

    def test_digest_mismatch(self) -> None:
        other_body = b"different body"
        other_fingerprint = fingerprint_for(make_edited_read(2, body=other_body))
        record = make_authorization_record(
            fingerprint=other_fingerprint, task_id=self.verified.task_id
        )
        decision = _decide(record, self.verified, other_fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "task_body_digest")

    def test_edit_and_revert_rejected(self) -> None:
        reverted = fingerprint_for(make_edited_read(3, body=self.body))
        self.assertEqual(reverted.body_sha256, self.fingerprint.body_sha256)
        decision = _decide(self.record, self.verified, reverted, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "edit_ids")

    def test_revoked_record(self) -> None:
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        ledger.revoke(self.record.key, 1, 1.0)
        decision = authorize(
            ledger, self.verified, self.fingerprint, 2.0, trusted=self.config
        )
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
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=make_trusted_config(policy_revision=4),
        )
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "policy_revision")

    def test_issued_in_future(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id, issued_at=10.0
        )
        decision = _decide(record, self.verified, self.fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "issued_at_in_future")

    def test_task_id_mismatch(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id="task-" + "0" * 64
        )
        decision = _decide(record, self.verified, self.fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.TASK_ID_MISMATCH)

    def test_record_repository_mismatch(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id, repo_id=1
        )
        decision = _decide(record, self.verified, self.fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)
        self.assertEqual(decision.detail, "record_repo_id")

    def test_fingerprint_repository_mismatch(self) -> None:
        other = fingerprint_for(make_edited_read(2, body=self.body, repo_id=1))
        decision = _decide(self.record, self.verified, other, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)
        self.assertEqual(decision.detail, "fingerprint_repo_id")

    def test_issue_number_mismatch(self) -> None:
        other = fingerprint_for(make_edited_read(2, body=self.body, issue_number=99))
        decision = _decide(self.record, self.verified, other, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.HISTORY_DRIFT)

    def test_untrusted_record_actor(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id, actor_id=12345
        )
        decision = _decide(record, self.verified, self.fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertEqual(decision.detail, "record_actor")

    def test_invalid_arguments(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            evaluate({"not": "record"}, self.verified, self.fingerprint, 0.0, trusted=self.config, ledger_head_revision=1)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.CONFIG_INVALID):
            _decide(self.record, self.verified, self.fingerprint, trusted={})
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            _decide(self.record, self.verified, "fingerprint")  # type: ignore[arg-type]
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            evaluate(self.record, self.verified, self.fingerprint, float("nan"), trusted=self.config, ledger_head_revision=1)

    def test_authorize_requires_ledger(self) -> None:
        with expect_reason(IntakeReason.LEDGER_INVALID):
            authorize(object(), self.verified, self.fingerprint, 0.0, trusted=self.config)  # type: ignore[arg-type]


class ScannerGateTest(unittest.TestCase):
    """A02-03: the scanner actor ID alone never authorizes at the final gate."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint,
            task_id=self.verified.task_id,
            actor_id=SCANNER_RUNNER_ACTOR_ID,
        )

    def test_scanner_actor_requires_provenance(self) -> None:
        decision = _decide(
            self.record, self.verified, self.fingerprint, trusted=self.config
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_required")

    def test_scanner_actor_with_bound_provenance_allowed(self) -> None:
        provenance = make_scanner_provenance_for(
            self.verified, self.fingerprint, self.config
        )
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            provenance=provenance,
        )
        self.assertTrue(decision.ok)

    def test_provenance_for_another_issue_rejected(self) -> None:
        provenance = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            self.config,
            ledger_overrides={
                "task_id": self.verified.task_id,
                "body_sha256": self.fingerprint.body_sha256,
                "target_issue_number": 99,
            },
            run_overrides={"issue_number": 99},
        )
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            provenance=provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_issue")

    def test_provenance_for_another_task_rejected(self) -> None:
        other_ledger = {
            "task_id": "task-" + "2" * 64,
            "body_sha256": self.fingerprint.body_sha256,
            "target_issue_number": self.fingerprint.issue_number,
        }
        provenance = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            self.config,
            ledger_overrides=other_ledger,
        )
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            provenance=provenance,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)

    def test_provenance_digest_mismatch_rejected(self) -> None:
        provenance = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            self.config,
            ledger_overrides={
                "task_id": self.verified.task_id,
                "body_sha256": "e" * 64,
                "target_issue_number": self.fingerprint.issue_number,
            },
        )
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            provenance=provenance,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)

    def test_provenance_for_other_scanner_config_rejected(self) -> None:
        provenance = make_scanner_provenance_for(
            self.verified, self.fingerprint, self.config
        )
        other_config = make_trusted_config(scanner={"workflow_id": 999})
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=other_config,
            provenance=provenance,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)

    def test_scanner_actor_cannot_authorize_manual_task(self) -> None:
        manual = make_task(source="maintainer", task_type="feature", include_upstream=False)
        manual_body = make_body(manual)
        verified, fingerprint = make_bundle(task=manual, body=manual_body, trusted=self.config)
        record = make_authorization_record(
            fingerprint=fingerprint,
            task_id=verified.task_id,
            actor_id=SCANNER_RUNNER_ACTOR_ID,
        )
        provenance = make_scanner_provenance_for(verified, fingerprint, self.config)
        decision = _decide(
            record,
            verified,
            fingerprint,
            trusted=self.config,
            provenance=provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_task_source")

    def test_authorize_scanner_path(self) -> None:
        provenance = make_scanner_provenance_for(
            self.verified, self.fingerprint, self.config
        )
        ledger = MemoryLedger()
        ledger.append(self.record, None)
        decision = authorize(
            ledger,
            self.verified,
            self.fingerprint,
            0.0,
            trusted=self.config,
            scanner_provenance=provenance,
        )
        self.assertTrue(decision.ok)


class ScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        bundle = make_bundle()
        self.verified, self.fingerprint = bundle
        self.record = make_authorization_record(fingerprint=self.fingerprint)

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
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    validate_requested_path(path)

    def test_case_ambiguity(self) -> None:
        record = make_authorization_record(scope=("Src/Agent_Loop",))
        self.assertIsNone(scope_denial(record.scope, "Src/Agent_Loop/file.py"))
        with expect_reason(IntakeReason.SCOPE_DENIED):
            require_scope(record, ["src/agent_loop/file.py"])
        self.assertEqual(scope_denial(record.scope, "src/agent_loop/file.py"), "case_ambiguity")

    def test_evaluate_denies_out_of_scope_paths(self) -> None:
        config = make_trusted_config()
        decision = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=config,
            paths=["scripts/run.ps1"],
        )
        self.assertIs(decision.reason, IntakeReason.SCOPE_DENIED)
        allowed = _decide(
            self.record,
            self.verified,
            self.fingerprint,
            trusted=config,
            paths=["src/agent_loop/intake/errors.py"],
        )
        self.assertTrue(allowed.ok)

    def test_evaluate_returns_decision_for_malformed_paths(self) -> None:
        config = make_trusted_config()
        for path in ("../escape", "/absolute/path", "src/./file.py", "C:/Windows/x"):
            with self.subTest(path=path):
                decision = _decide(
                    self.record,
                    self.verified,
                    self.fingerprint,
                    trusted=config,
                    paths=[path],
                )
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
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_reapproval_after_revocation(self) -> None:
        revoked = self.ledger.revoke(self.record.key, 1, 1.0)
        self.assertEqual(revoked.authorization_revision, 2)
        fresh = make_authorization_record(
            fingerprint=self.fingerprint,
            task_id=self.verified.task_id,
            authorization_revision=3,
            issued_at=2.0,
        )
        self.ledger.append(fresh, 2)
        decision = authorize(
            self.ledger, self.verified, self.fingerprint, 3.0, trusted=self.config
        )
        self.assertTrue(decision.ok)
        self.assertEqual(decision.authorization_revision, 3)

    def test_reapproval_after_body_change(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        changed_task = make_task(title="Updated synthetic task")
        changed_body = make_body(changed_task)
        changed_verified, changed = make_bundle(
            task=changed_task, body=changed_body, trusted=self.config
        )
        updated = make_authorization_record(
            fingerprint=changed, task_id=changed_verified.task_id, authorization_revision=3, issued_at=1.0
        )
        self.ledger.append(updated, 2)
        allowed = authorize(
            self.ledger, changed_verified, changed, 2.0, trusted=self.config
        )
        self.assertTrue(allowed.ok)
        stale = _decide(self.record, changed_verified, changed, trusted=self.config, head=1)
        self.assertIs(stale.reason, IntakeReason.DIGEST_MISMATCH)

    def test_append_after_revocation_requires_current_revision(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        with self.assertRaises(LedgerConflict):
            self.ledger.append(
                make_authorization_record(
                    fingerprint=self.fingerprint,
                    task_id=self.verified.task_id,
                    authorization_revision=2,
                    issued_at=2.0,
                ),
                1,
            )

    def test_reapproval_with_same_binding_after_revocation_is_allowed(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        blocked = authorize(
            self.ledger, self.verified, self.fingerprint, 2.0, trusted=self.config
        )
        self.assertIs(blocked.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint,
                task_id=self.verified.task_id,
                authorization_revision=3,
                issued_at=2.0,
            ),
            2,
        )
        decision = authorize(
            self.ledger, self.verified, self.fingerprint, 2.5, trusted=self.config
        )
        self.assertTrue(decision.ok)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
