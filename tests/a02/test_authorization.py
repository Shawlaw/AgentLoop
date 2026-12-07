"""A02 authorization tests: unforgeable capabilities, internal ledger head, Issue gate."""

from __future__ import annotations

import copy
import dataclasses
import inspect
import pickle
import unittest
from types import SimpleNamespace

import agent_loop.intake.authorization as authorization_module
from agent_loop.intake.authorization import (
    AuthorizationLedger,
    AuthorizationRecord,
    LedgerKey,
    MemoryLedger,
    VerifiedTask,
    authorization_key,
    authorize,
    require_scope,
    scope_covers,
    scope_denial,
    validate_requested_path,
    validate_scope,
    verify_task_from_body,
)
from agent_loop.intake.errors import IntakeError, IntakeReason, LedgerConflict
from agent_loop.intake.identity import (
    ActorIdentity,
    AuthorKind,
    ScannerProvenance,
    ScannerTaskRecord,
)

from .helpers import (
    ISSUE_NUMBER,
    MAINTAINER_ACTOR_ID,
    REPO_FULL_NAME,
    REPO_ID,
    SCANNER_RUNNER_ACTOR_ID,
    expect_reason,
    fingerprint_for,
    make_authorization_record,
    make_body,
    make_bundle,
    make_edited_read,
    make_envelope_body,
    make_issue_metadata,
    make_scanner_provenance_for,
    make_task,
    make_trusted_config,
)


def _gate(
    ledger,
    verified,
    fingerprint,
    *,
    meta=None,
    trusted=None,
    provenance=None,
    paths=(),
    now=0.0,
):
    return authorize(
        ledger,
        verified=verified,
        fingerprint=fingerprint,
        issue_meta=meta if meta is not None else make_issue_metadata(),
        trusted=trusted if trusted is not None else make_trusted_config(),
        now=now,
        scanner_provenance=provenance,
        paths=paths,
    )


class UnforgeableVerifiedTaskTest(unittest.TestCase):
    """A02-01: the verified task is an opaque, policy-bound capability."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_direct_construction_rejected(self) -> None:
        with self.assertRaises(TypeError):
            VerifiedTask(task=make_task(), body_sha256=self.fingerprint.body_sha256)  # type: ignore[call-arg]

    def test_dataclass_replace_rejected(self) -> None:
        with self.assertRaises(TypeError):
            dataclasses.replace(self.verified, task_id="task-" + "0" * 64)

    def test_copy_and_pickle_rejected(self) -> None:
        with self.assertRaises(TypeError):
            copy.copy(self.verified)
        with self.assertRaises(TypeError):
            copy.deepcopy(self.verified)
        with self.assertRaises(TypeError):
            pickle.dumps(self.verified)

    def test_attribute_assignment_rejected(self) -> None:
        with self.assertRaises(TypeError):
            self.verified.task_id = "task-" + "0" * 64  # type: ignore[misc]

    def test_payload_tampering_rejected(self) -> None:
        # Even a low-level field rewrite is caught: the HMAC covers the task.
        forged_task = dict(self.verified.task)
        forged_task["title"] = "forged title"
        forged_map = dict(self.verified.as_mapping())
        forged_map["task"] = forged_task
        object.__setattr__(self.verified, "_fields", forged_map)
        error = None
        try:
            _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config)
        except IntakeError as exc:
            error = exc
        self.assertIsNotNone(error)
        self.assertIs(error.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(error.detail, "verified_task_signature")

    def test_allowlist_change_after_verification_rejected(self) -> None:
        widened = make_trusted_config(
            upstreams=[
                {
                    "repository": "Example/Upstream",
                    "ref_prefix": "refs/heads/",
                    "shas": ["a" * 40, "b" * 40, "c" * 40],
                }
            ]
        )
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=widened)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "policy_changed")

    def test_maintainer_set_change_after_verification_rejected(self) -> None:
        narrowed = make_trusted_config(maintainer_actor_ids=(MAINTAINER_ACTOR_ID,))
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=narrowed)
        self.assertFalse(decision.ok)
        self.assertEqual(decision.detail, "policy_changed")

    def test_scanner_identity_change_after_verification_rejected(self) -> None:
        changed = make_trusted_config(scanner={"workflow_id": 999})
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=changed)
        self.assertFalse(decision.ok)
        self.assertEqual(decision.detail, "policy_changed")

    def test_subclass_rejected(self) -> None:
        from agent_loop.intake.authorization import VerifiedTask as RealVerifiedTask

        class EvilVerified(RealVerifiedTask):
            def _signature_ok(self) -> bool:  # noqa: D401
                return True

            def as_mapping(self):  # noqa: ANN201
                return dict(self.verified_fields_for_attack)

        attacker = object.__new__(EvilVerified)
        object.__setattr__(
            attacker, "_fields", dict(self.verified.as_mapping())
        )
        object.__setattr__(
            attacker,
            "_signature",
            object.__getattribute__(self.verified, "_signature"),
        )
        object.__setattr__(attacker, "verified_fields_for_attack", dict(self.verified.as_mapping()))
        for gate in (
            lambda: _gate(self.ledger, attacker, self.fingerprint, trusted=self.config),
        ):
            with self.assertRaises(IntakeError) as ctx:
                gate()
            self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
            self.assertEqual(ctx.exception.detail, "verified_task_type")

    def test_uninitialised_capability_rejected(self) -> None:
        empty = object.__new__(VerifiedTask)
        with self.assertRaises(IntakeError) as ctx:
            _gate(self.ledger, empty, self.fingerprint, trusted=self.config)
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "verified_task_uninitialised")

    def test_corrupt_initialised_capability_rejected(self) -> None:
        for bad_signature in ("\u00e9" * 64, b"\xff" * 32, 123, "0" * 64 + "\n"):
            with self.subTest(signature=repr(bad_signature)):
                bad = object.__new__(VerifiedTask)
                object.__setattr__(bad, "_fields", dict(self.verified.as_mapping()))
                object.__setattr__(bad, "_signature", bad_signature)
                with self.assertRaises(IntakeError) as ctx:
                    _gate(self.ledger, bad, self.fingerprint, trusted=self.config)
                self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
                self.assertEqual(ctx.exception.detail, "verified_task_corrupt")
        unserializable = object.__new__(VerifiedTask)
        fields = dict(self.verified.as_mapping())
        fields["task"] = {"nested": {"value": {1, 2}}}
        object.__setattr__(unserializable, "_fields", fields)
        object.__setattr__(unserializable, "_signature", "0" * 64)
        with self.assertRaises(IntakeError) as ctx:
            _gate(self.ledger, unserializable, self.fingerprint, trusted=self.config)
        self.assertEqual(ctx.exception.detail, "verified_task_corrupt")

    def test_missing_field_mapping_rejected(self) -> None:
        for missing in ("task", "policy_fingerprint"):
            with self.subTest(missing=missing):
                bad = object.__new__(VerifiedTask)
                fields = dict(self.verified.as_mapping())
                fields.pop(missing)
                object.__setattr__(bad, "_fields", fields)
                object.__setattr__(bad, "_signature", "0" * 64)
                with self.assertRaises(IntakeError) as ctx:
                    _gate(self.ledger, bad, self.fingerprint, trusted=self.config)
                self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
                self.assertEqual(ctx.exception.detail, "verified_task_corrupt")

    def test_verified_task_issue_binding(self) -> None:
        other_read = make_edited_read(2, body=make_body(), issue_number=ISSUE_NUMBER + 1)
        other_fingerprint = fingerprint_for(other_read)
        other_verified = verify_task_from_body(make_body(), other_fingerprint, self.config)
        with expect_reason(IntakeReason.AUTHORIZATION_MISSING):
            # The ledger key is the fingerprint's Issue: no record there.
            _gate(
                self.ledger,
                other_verified,
                other_fingerprint,
                trusted=self.config,
                meta=make_issue_metadata(issue_number=ISSUE_NUMBER + 1),
            )


class InternalLedgerHeadTest(unittest.TestCase):
    """A02-02: the gate reads the protected ledger head itself."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_no_public_evaluator_with_caller_revision(self) -> None:
        self.assertNotIn("evaluate", authorization_module.__all__)
        self.assertFalse(hasattr(authorization_module, "evaluate"))
        parameters = inspect.signature(authorize).parameters
        self.assertNotIn("ledger_head_revision", parameters)
        self.assertIn("ledger", parameters)

    def test_cached_record_rejected_after_revoke(self) -> None:
        first = _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertTrue(first.ok)
        cached = first.record
        self.ledger.revoke(self.record.key, 1, 1.0)
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config, now=2.0)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.assertTrue(cached.is_revoked is False)

    def test_head_is_read_from_ledger_each_call(self) -> None:
        calls = {"latest": 0}

        class CountingLedger(MemoryLedger):
            def latest(self, key):  # noqa: ANN001
                calls["latest"] += 1
                return super().latest(key)

        ledger = CountingLedger()
        ledger.append(self.record, None)
        _gate(ledger, self.verified, self.fingerprint, trusted=self.config)
        _gate(ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertEqual(calls["latest"], 2)

    def test_missing_record(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_MISSING):
            _gate(MemoryLedger(), self.verified, self.fingerprint, trusted=self.config)

    def test_revocation_forces_reapproval(self) -> None:
        self.ledger.revoke(self.record.key, 1, 1.0)
        fresh = make_authorization_record(
            fingerprint=self.fingerprint,
            task_id=self.verified.task_id,
            authorization_revision=3,
            issued_at=2.0,
        )
        self.ledger.append(fresh, 2)
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config, now=3.0)
        self.assertTrue(decision.ok)
        self.assertEqual(decision.authorization_revision, 3)


class IssueMetadataGateTest(unittest.TestCase):
    """A02-R2-01: authoritative Issue author/state metadata is part of the gate."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_trusted_author_allowed(self) -> None:
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertTrue(decision.ok)

    def test_trusted_approver_with_untrusted_issue_author_rejected(self) -> None:
        meta = make_issue_metadata(actor_id=12345, login="random-user")
        decision = _gate(
            self.ledger, self.verified, self.fingerprint, trusted=self.config, meta=meta
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)

    def test_untrusted_approver_with_trusted_author_rejected(self) -> None:
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint,
                task_id=self.verified.task_id,
                actor_id=12345,
            ),
            None,
        )
        decision = _gate(ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertEqual(decision.detail, "record_actor")

    def test_closed_issue_rejected(self) -> None:
        meta = make_issue_metadata(state="closed")
        decision = _gate(
            self.ledger, self.verified, self.fingerprint, trusted=self.config, meta=meta
        )
        self.assertIs(decision.reason, IntakeReason.ISSUE_NOT_OPEN)

    def test_issue_repository_mismatch(self) -> None:
        for meta in (
            make_issue_metadata(repo_id=1),
            make_issue_metadata(repo_full_name="Example/Other"),
        ):
            with self.subTest(meta=meta):
                decision = _gate(
                    self.ledger, self.verified, self.fingerprint, trusted=self.config, meta=meta
                )
                self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)

    def test_issue_number_mismatch(self) -> None:
        meta = make_issue_metadata(issue_number=ISSUE_NUMBER + 1)
        decision = _gate(
            self.ledger, self.verified, self.fingerprint, trusted=self.config, meta=meta
        )
        self.assertIs(decision.reason, IntakeReason.HISTORY_DRIFT)

    def test_meta_type_required(self) -> None:
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            authorize(
                self.ledger,
                verified=self.verified,
                fingerprint=self.fingerprint,
                issue_meta={"issue_number": ISSUE_NUMBER},  # type: ignore[arg-type]
                trusted=self.config,
                now=0.0,
            )

    def test_malformed_metadata_ids_rejected(self) -> None:
        for field in ("repo_id", "issue_id", "issue_number", "actor_id"):
            with self.subTest(field=field):
                meta = make_issue_metadata()
                target = meta.author if field == "actor_id" else meta
                object.__setattr__(target, field, float(getattr(target, field)))
                with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
                    _gate(self.ledger, self.verified, self.fingerprint, meta=meta)

    def test_incomplete_metadata_actor_rejected(self) -> None:
        meta = make_issue_metadata()
        object.__setattr__(meta, "author", object.__new__(ActorIdentity))
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            _gate(self.ledger, self.verified, self.fingerprint, meta=meta)

    def test_wrong_type_metadata_actor_rejected(self) -> None:
        meta = make_issue_metadata()
        actor = SimpleNamespace(actor_id=meta.author.actor_id, login=meta.author.login)
        object.__setattr__(meta, "author", actor)
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            _gate(self.ledger, self.verified, self.fingerprint, meta=meta)


class ScannerGateTest(unittest.TestCase):
    """A02-03: machine attestations are opaque and Issue/task bound."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint,
            task_id=self.verified.task_id,
            actor_id=SCANNER_RUNNER_ACTOR_ID,
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)
        self.meta = make_issue_metadata(
            actor_id=SCANNER_RUNNER_ACTOR_ID, login="github-actions[bot]"
        )
        self.provenance = make_scanner_provenance_for(
            self.verified, self.fingerprint, self.config
        )

    def test_valid_scanner_flow_allowed(self) -> None:
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=self.provenance,
        )
        self.assertTrue(decision.ok)

    def test_direct_provenance_construction_rejected(self) -> None:
        with self.assertRaises(TypeError):
            ScannerProvenance()  # type: ignore[call-arg]

    def test_provenance_copy_and_replace_rejected(self) -> None:
        with self.assertRaises(TypeError):
            copy.copy(self.provenance)
        with self.assertRaises(TypeError):
            copy.deepcopy(self.provenance)
        with self.assertRaises(TypeError):
            dataclasses.replace(self.provenance)
        with self.assertRaises(TypeError):
            pickle.dumps(self.provenance)

    def test_provenance_tampering_rejected(self) -> None:
        forged = dict(self.provenance.as_mapping())
        forged["target_issue_number"] = ISSUE_NUMBER + 1
        object.__setattr__(self.provenance, "_fields", forged)
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=self.provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_signature")

    def test_provenance_required(self) -> None:
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_required")

    def test_scanner_provenance_for_another_issue_rejected(self) -> None:
        other = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            self.config,
            ledger_overrides={
                "task_id": self.verified.task_id,
                "body_sha256": self.fingerprint.body_sha256,
                "target_issue_number": ISSUE_NUMBER + 1,
            },
            run_overrides={"issue_number": ISSUE_NUMBER + 1},
        )
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=other,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_issue")

    def test_scanner_provenance_for_another_task_rejected(self) -> None:
        other = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            self.config,
            ledger_overrides={
                "task_id": "task-" + "2" * 64,
                "body_sha256": self.fingerprint.body_sha256,
                "target_issue_number": ISSUE_NUMBER,
            },
        )
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=other,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)

    def test_scanner_provenance_from_other_config_rejected(self) -> None:
        # Attestation issued under a *different* scanner identity must not pass
        # the binding check even when the trusted config used by the gate is
        # the one the task was verified under.
        other_config = make_trusted_config(scanner={"app_id": 999})
        other_provenance = make_scanner_provenance_for(
            self.verified,
            self.fingerprint,
            other_config,
            run_overrides={"app_id": 999},
            ledger_overrides={"app_id": 999},
        )
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=other_provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_policy")

    def test_scanner_config_change_after_verification_rejected(self) -> None:
        other_config = make_trusted_config(scanner={"app_id": 999})
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=other_config,
            meta=self.meta,
            provenance=self.provenance,
        )
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)

    def test_maintainer_author_with_scanner_approval_rejected(self) -> None:
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=make_issue_metadata(actor_id=MAINTAINER_ACTOR_ID),
            provenance=self.provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertEqual(decision.detail, "author_kind_mismatch")

    def test_scanner_author_with_maintainer_approval_rejected(self) -> None:
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint,
                task_id=self.verified.task_id,
                actor_id=MAINTAINER_ACTOR_ID,
            ),
            None,
        )
        decision = _gate(ledger, self.verified, self.fingerprint, trusted=self.config, meta=self.meta)
        self.assertIs(decision.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertEqual(decision.detail, "author_kind_mismatch")

    def test_scanner_actor_cannot_authorize_manual_task(self) -> None:
        from .helpers import make_prepared_manual, verify_manual_body

        prepared = make_prepared_manual()
        verified, fingerprint = verify_manual_body(prepared.body, trusted=self.config)
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=fingerprint,
                task_id=verified.task_id,
                actor_id=SCANNER_RUNNER_ACTOR_ID,
            ),
            None,
        )
        provenance = make_scanner_provenance_for(verified, fingerprint, self.config)
        decision = _gate(
            ledger,
            verified,
            fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=provenance,
        )
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_task_source")

    def test_provenance_subclass_rejected(self) -> None:
        from agent_loop.intake.identity import ScannerProvenance as RealProvenance

        class EvilProvenance(RealProvenance):
            pass

        attacker = object.__new__(EvilProvenance)
        object.__setattr__(attacker, "_fields", dict(self.provenance.as_mapping()))
        object.__setattr__(
            attacker,
            "_signature",
            object.__getattribute__(self.provenance, "_signature"),
        )
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=attacker,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_type")

    def test_provenance_uninitialised_rejected(self) -> None:
        empty = object.__new__(ScannerProvenance)
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=empty,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_uninitialised")

    def test_provenance_from_previous_policy_rejected(self) -> None:
        # Same scanner identity, same task/Issue/digest, only the protected
        # policy revision differs: the signed provenance must not be replayable.
        old_config = make_trusted_config(policy_revision=self.config.policy_revision - 1)
        old_provenance = make_scanner_provenance_for(
            self.verified, self.fingerprint, old_config
        )
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            meta=self.meta,
            provenance=old_provenance,
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(decision.detail, "provenance_policy")

    def test_issue_node_mismatch_rejected(self) -> None:
        meta = make_issue_metadata(node_id="I_kwDOOtherNode")
        decision = _gate(
            self.ledger, self.verified, self.fingerprint, trusted=self.config, meta=meta
        )
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.HISTORY_DRIFT)
        self.assertEqual(decision.detail, "issue_node")

    def test_overlapping_scanner_and_maintainer_identity_rejected(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(
                maintainer_actor_ids=(MAINTAINER_ACTOR_ID, SCANNER_RUNNER_ACTOR_ID)
            )


class VersionBindingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def test_allow_verified_task(self) -> None:
        decision = _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertTrue(decision.ok)
        self.assertIsNone(decision.reason)
        self.assertEqual(decision.authorization_revision, 1)
        self.assertEqual(decision.require_ok(), self.record)

    def test_raw_mapping_rejected(self) -> None:
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            _gate(self.ledger, dict(make_task()), self.fingerprint, trusted=self.config)

    def test_body_digest_mismatch(self) -> None:
        other_body = b"different body"
        other_fingerprint = fingerprint_for(make_edited_read(2, body=other_body))
        record = make_authorization_record(
            fingerprint=other_fingerprint, task_id=self.verified.task_id
        )
        ledger = MemoryLedger()
        ledger.append(record, None)
        decision = _gate(ledger, self.verified, other_fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)

    def test_edit_and_revert_rejected(self) -> None:
        reverted = fingerprint_for(make_edited_read(3, body=make_body()))
        self.assertEqual(reverted.body_sha256, self.fingerprint.body_sha256)
        decision = _gate(self.ledger, self.verified, reverted, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertEqual(decision.detail, "edit_ids")

    def test_reconstructed_fingerprint_cannot_authorize(self) -> None:
        unsigned = dataclasses.replace(self.fingerprint)
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            _gate(self.ledger, self.verified, unsigned, trusted=self.config)

    def test_tampered_consensus_fingerprint_cannot_restore_old_approval(self) -> None:
        reverted = fingerprint_for(make_edited_read(3, body=make_body()))
        self.assertEqual(reverted.body_sha256, self.fingerprint.body_sha256)
        self.assertNotEqual(reverted.edit_ids, self.fingerprint.edit_ids)
        object.__setattr__(reverted, "edit_ids", self.fingerprint.edit_ids)
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            _gate(self.ledger, self.verified, reverted, trusted=self.config)

    def test_task_id_mismatch(self) -> None:
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint, task_id="task-" + "0" * 64
            ),
            None,
        )
        decision = _gate(ledger, self.verified, self.fingerprint, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.TASK_ID_MISMATCH)

    def test_policy_revision_mismatch(self) -> None:
        # Same config for verification and authorization; only the ledger
        # record's policy revision differs, so this isolates the ledger guard.
        verified, fingerprint = make_bundle(trusted=self.config)
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=fingerprint,
                task_id=verified.task_id,
                policy_revision=self.config.policy_revision - 1,
            ),
            None,
        )
        decision = _gate(ledger, verified, fingerprint, trusted=self.config)
        self.assertFalse(decision.ok)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "policy_revision")

    def test_issued_in_future(self) -> None:
        ledger = MemoryLedger()
        ledger.append(
            make_authorization_record(
                fingerprint=self.fingerprint,
                task_id=self.verified.task_id,
                issued_at=10.0,
            ),
            None,
        )
        decision = _gate(ledger, self.verified, self.fingerprint, trusted=self.config, now=0.0)
        self.assertIs(decision.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertEqual(decision.detail, "issued_at_in_future")

    def test_fingerprint_repository_mismatch(self) -> None:
        other = fingerprint_for(make_edited_read(2, body=make_body(), repo_id=1))
        decision = _gate(self.ledger, self.verified, other, trusted=self.config)
        self.assertIs(decision.reason, IntakeReason.REPOSITORY_MISMATCH)

    def test_invalid_arguments(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            _gate(self.ledger, self.verified, self.fingerprint, trusted={})
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            _gate(self.ledger, self.verified, "fingerprint")  # type: ignore[arg-type]
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            _gate(self.ledger, self.verified, self.fingerprint, trusted=self.config, now=float("nan"))
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            _gate(object(), self.verified, self.fingerprint, trusted=self.config)


class ScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(fingerprint=self.fingerprint)
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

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

    def test_require_scope_rejects_malformed_collection(self) -> None:
        for paths in (None, "src/agent_loop/intake", {"src": True}):
            with self.subTest(paths=repr(paths)):
                with expect_reason(IntakeReason.SCOPE_DENIED):
                    require_scope(self.record, paths)

    def test_case_ambiguity(self) -> None:
        record = make_authorization_record(scope=("Src/Agent_Loop",))
        self.assertIsNone(scope_denial(record.scope, "Src/Agent_Loop/file.py"))
        with expect_reason(IntakeReason.SCOPE_DENIED):
            require_scope(record, ["src/agent_loop/file.py"])
        self.assertEqual(scope_denial(record.scope, "src/agent_loop/file.py"), "case_ambiguity")

    def test_gate_denies_out_of_scope_paths(self) -> None:
        decision = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            paths=["scripts/run.ps1"],
        )
        self.assertIs(decision.reason, IntakeReason.SCOPE_DENIED)
        allowed = _gate(
            self.ledger,
            self.verified,
            self.fingerprint,
            trusted=self.config,
            paths=["src/agent_loop/intake/errors.py"],
        )
        self.assertTrue(allowed.ok)

    def test_gate_returns_decision_for_malformed_paths(self) -> None:
        for path in ("../escape", "/absolute/path", "src/./file.py", "C:/Windows/x"):
            with self.subTest(path=path):
                decision = _gate(
                    self.ledger,
                    self.verified,
                    self.fingerprint,
                    trusted=self.config,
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

    def test_scalar_scope_rejected(self) -> None:
        for scope in ("src", b"src", {"src": True}):
            with self.subTest(scope=scope):
                with expect_reason(IntakeReason.SCOPE_INVALID):
                    validate_scope(scope)

    def test_malformed_path_collections_rejected(self) -> None:
        for paths in (None, "", b"", {"src": True}, set(), iter(["src"]), 42):
            with self.subTest(paths=repr(paths)):
                with self.assertRaises(IntakeError) as ctx:
                    _gate(
                        self.ledger,
                        self.verified,
                        self.fingerprint,
                        trusted=self.config,
                        paths=paths,
                    )
                self.assertIs(ctx.exception.reason, IntakeReason.SCOPE_DENIED)
                self.assertEqual(ctx.exception.detail, "paths_collection")

    def test_empty_path_sequence_allowed(self) -> None:
        self.assertTrue(
            _gate(
                self.ledger, self.verified, self.fingerprint, trusted=self.config, paths=[]
            ).ok
        )
        self.assertTrue(
            _gate(
                self.ledger, self.verified, self.fingerprint, trusted=self.config, paths=()
            ).ok
        )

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
        for kwargs in (
            {"authorization_revision": 0},
            {"actor_id": 0},
            {"repo_id": 0},
            {"issue_number": 0},
            {"policy_revision": 0},
        ):
            with self.subTest(**kwargs):
                with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
                    make_authorization_record(**kwargs)

    def test_record_is_immutable(self) -> None:
        record = make_authorization_record()
        with self.assertRaises(Exception):
            record.body_sha256 = "0" * 64  # type: ignore[misc]
        self.assertIsInstance(record, AuthorizationRecord)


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
        duplicate = make_authorization_record(authorization_revision=2, issued_at=1.0)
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
        self.assertEqual(
            authorization_key(self.record), LedgerKey(repo_id=REPO_ID, issue_number=ISSUE_NUMBER)
        )
        self.assertEqual(self.record.key, authorization_key(self.record))


class VerifiedTaskFactoryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()

    def test_factory_derives_task_from_body(self) -> None:
        verified, fingerprint = make_bundle(trusted=self.config)
        self.assertEqual(verified.task_id, make_task()["task_id"])
        self.assertEqual(verified.body_sha256, fingerprint.body_sha256)
        self.assertEqual(verified.source, "upstream-sync")
        self.assertEqual(verified.repo_full_name, REPO_FULL_NAME)
        self.assertEqual(verified.issue_number, fingerprint.issue_number)
        self.assertIsInstance(verified, VerifiedTask)

    def test_body_digest_must_match_fingerprint(self) -> None:
        body = make_body()
        other_read = make_edited_read(2, body=b"completely different body")
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            verify_task_from_body(body, fingerprint_for(other_read), self.config)

    def test_repository_mismatch_rejected(self) -> None:
        task = make_task(target_repo="Example/Other")
        body = make_body(task)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            verify_task_from_body(body, fingerprint_for(make_edited_read(2, body=body)), self.config)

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

    def test_maintainer_task_derives_from_body(self) -> None:
        from .helpers import make_prepared_manual

        prepared = make_prepared_manual(trusted=self.config)
        verified = verify_task_from_body(
            prepared.body,
            fingerprint_for(make_edited_read(2, body=prepared.body)),
            self.config,
        )
        self.assertEqual(verified.source, "maintainer")
        self.assertEqual(verified.task_id, prepared.task["task_id"])

    def test_manual_task_body_substitution_detected(self) -> None:
        from .helpers import make_prepared_manual

        prepared = make_prepared_manual(trusted=self.config)
        fingerprint = fingerprint_for(make_edited_read(2, body=prepared.body))
        substituted = make_envelope_body(
            {**dict(prepared.task), "title": "Substituted title"}
        )
        with expect_reason(IntakeReason.DIGEST_MISMATCH):
            verify_task_from_body(substituted, fingerprint, self.config)

    def test_bad_inputs(self) -> None:
        verified, fingerprint = make_bundle()
        with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
            verify_task_from_body("body", fingerprint, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            verify_task_from_body(make_body(), {"fingerprint": 1}, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.CONFIG_INVALID):
            verify_task_from_body(make_body(), fingerprint, {})  # type: ignore[arg-type]


class LedgerTranslationTest(unittest.TestCase):
    """A02-R3-07: backend failures never leak through the public gate."""

    CANARY = "CANARY-LEDGER-9f31c"

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)

    def _authorize(self, ledger):  # noqa: ANN001, ANN202
        return authorize(
            ledger,
            verified=self.verified,
            fingerprint=self.fingerprint,
            issue_meta=make_issue_metadata(),
            trusted=self.config,
            now=0.0,
        )

    def test_backend_exception_translated(self) -> None:
        canary = self.CANARY

        class Exploding:
            def latest(self, key):  # noqa: ANN001
                raise RuntimeError(canary)

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(Exploding())
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_lookup_failed")
        self.assertNotIn(self.CANARY, str(ctx.exception))
        self.assertNotIn(self.CANARY, repr(ctx.exception))
        self.assertNotIn(self.CANARY, str(ctx.exception.as_dict()))

    def test_backend_intake_error_detail_not_forwarded(self) -> None:
        canary = self.CANARY

        class Leaky:
            def latest(self, key):  # noqa: ANN001
                raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, canary)

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(Leaky())
        self.assertEqual(ctx.exception.detail, "ledger_lookup_failed")
        self.assertNotIn(self.CANARY, str(ctx.exception))

    def test_malformed_head_rejected(self) -> None:
        class Malformed:
            def latest(self, key):  # noqa: ANN001
                return {"not": "a record"}

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(Malformed())
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_latest_lookup_failure_translated(self) -> None:
        class BadAttribute:
            def __getattr__(self, name: str):
                raise RuntimeError(self_canary)

        self_canary = self.CANARY
        with self.assertRaises(IntakeError) as ctx:
            self._authorize(BadAttribute())
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_lookup_failed")
        self.assertNotIn(self.CANARY, str(ctx.exception))

    def test_incomplete_exact_type_record_rejected(self) -> None:
        incomplete = object.__new__(AuthorizationRecord)

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return incomplete

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(FakeLedger())
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_record_with_corrupt_field_rejected(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        object.__setattr__(record, "body_sha256", None)

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return record

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(FakeLedger())
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_mapping_scope_record_cannot_authorize_paths(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        # A mapping-valued scope would previously become a tuple of its keys.
        object.__setattr__(record, "scope", {"src/agent_loop/intake": True})

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return record

        with self.assertRaises(IntakeError) as ctx:
            authorize(
                FakeLedger(),
                verified=self.verified,
                fingerprint=self.fingerprint,
                issue_meta=make_issue_metadata(),
                trusted=self.config,
                now=0.0,
                paths=["src/agent_loop/intake/errors.py"],
            )
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_scalar_edit_ids_record_rejected(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        object.__setattr__(record, "edit_ids", "edit-1edit-2")

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return record

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(FakeLedger())
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_constructor_rejects_mapping_edit_ids_from_backend(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        mapping = dict.fromkeys(record.edit_ids, True)

        class DecodingLedger:
            def latest(self, key):  # noqa: ANN001
                return dataclasses.replace(record, edit_ids=mapping)

        with self.subTest(boundary="construction"):
            with expect_reason(IntakeReason.AUTHORIZATION_INVALID):
                dataclasses.replace(record, edit_ids=mapping)
        with self.subTest(boundary="authorization"):
            with self.assertRaises(IntakeError) as ctx:
                self._authorize(DecodingLedger())
            self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
            self.assertEqual(ctx.exception.detail, "ledger_lookup_failed")

    def test_oversized_timestamp_record_rejected(self) -> None:
        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        object.__setattr__(record, "issued_at", 10**400)

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return record

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(FakeLedger())
        self.assertIs(ctx.exception.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")

    def test_record_subclass_rejected(self) -> None:
        class EvilRecord(AuthorizationRecord):
            pass

        record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        evil = EvilRecord(
            repo_id=record.repo_id,
            issue_number=record.issue_number,
            task_id=record.task_id,
            body_sha256=record.body_sha256,
            edit_ids=record.edit_ids,
            actor_id=record.actor_id,
            policy_revision=record.policy_revision,
            authorization_revision=record.authorization_revision,
            scope=record.scope,
            issued_at=record.issued_at,
        )

        class FakeLedger:
            def latest(self, key):  # noqa: ANN001
                return evil

        with self.assertRaises(IntakeError) as ctx:
            self._authorize(FakeLedger())
        self.assertEqual(ctx.exception.detail, "ledger_record_invalid")


class ScannerTaskRecordContractTest(unittest.TestCase):
    def test_record_is_plain_untrusted_data(self) -> None:
        record = ScannerTaskRecord(
            task_id="task-" + "1" * 64,
            target_repository=REPO_FULL_NAME,
            body_sha256="0" * 64,
            source_sha="1" * 40,
        )
        self.assertEqual(record.target_repository, REPO_FULL_NAME)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
