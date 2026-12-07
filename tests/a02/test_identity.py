"""A02 identity tests: actor IDs, upstream allowlist, scanner provenance."""

from __future__ import annotations

import copy
import dataclasses
import pickle
import unittest

from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.identity import (
    ActorIdentity,
    AuthorKind,
    ScanRunEvidence,
    ScannerIdentity,
    ScannerProvenance,
    ScannerTaskRecord,
    TrustedConfig,
    UpstreamAllowance,
    authorize_scanner_issue,
    require_scanner_provenance_fields,
    trusted_config_fingerprint,
    validate_issue_author,
    validate_scanner_provenance,
    validate_task_repository,
    validate_upstream,
)

from .helpers import (
    MAINTAINER_ACTOR_ID,
    REPO_FULL_NAME,
    SCANNER_REPO_ID,
    SCANNER_RUNNER_ACTOR_ID,
    SECOND_MAINTAINER_ACTOR_ID,
    digest,
    expect_reason,
    fingerprint_for,
    make_bundle,
    make_edited_read,
    make_scanner_provenance_for,
    make_body,
    make_issue_metadata,
    make_ledger_entry,
    make_run_evidence,
    make_scanner_record,
    make_task,
    make_trusted_config,
)

FORGED_BOT = "github-actions[bot]"


class TrustedConfigValidationTest(unittest.TestCase):
    def test_fixture_config_builds(self) -> None:
        config = make_trusted_config()
        self.assertEqual(config.repo_id, 4242)
        self.assertIn(MAINTAINER_ACTOR_ID, config.maintainer_actor_ids)
        self.assertEqual(config.scanner.repo_id, SCANNER_REPO_ID)

    def test_invalid_repo_name(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(repo_full_name="Example")

    def test_invalid_repo_id(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(repo_id=0)

    def test_invalid_policy_revision(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(policy_revision=0)

    def test_invalid_maintainer_actor_id(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(maintainer_actor_ids=(MAINTAINER_ACTOR_ID, 0))

    def test_invalid_upstream_allowance(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(upstreams=[{"repository": "Example/Upstream", "ref_prefix": "main", "shas": ["a" * 40]}])
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(upstreams=[{"repository": "Example/Upstream", "ref_prefix": "refs/heads/", "shas": []}])
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(upstreams=[{"repository": "Example/Upstream", "ref_prefix": "refs/heads/", "shas": ["not-a-sha"]}])

    def test_non_allowance_upstream(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            TrustedConfig(
                repo_full_name=REPO_FULL_NAME,
                repo_id=4242,
                upstreams=({"repository": "Example/Upstream"},),  # type: ignore[arg-type]
                maintainer_actor_ids=frozenset({MAINTAINER_ACTOR_ID}),
                scanner=make_trusted_config().scanner,
                policy_revision=3,
            )

    def test_invalid_scanner_workflow_path(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(scanner={"workflow_path": "scan.yml"})

    def test_invalid_scanner_workflow_ref(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(scanner={"workflow_ref": "main"})

    def test_empty_allowed_events(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            make_trusted_config(scanner={"allowed_events": []})

    def test_invalid_scanner_ids(self) -> None:
        for field in ("repo_id", "workflow_id", "app_id", "runner_actor_id"):
            with self.subTest(field=field):
                with expect_reason(IntakeReason.CONFIG_INVALID):
                    make_trusted_config(scanner={field: 0})

    def test_non_allowance_sha_membership(self) -> None:
        allowance = UpstreamAllowance(
            repository="Example/Upstream", ref_prefix="refs/heads/", shas=frozenset({"a" * 40})
        )
        self.assertTrue(allowance.allows_sha("a" * 40))
        self.assertTrue(allowance.allows_sha(None))
        self.assertFalse(allowance.allows_sha("b" * 40))
        self.assertTrue(allowance.allows_ref("refs/heads/main"))
        self.assertFalse(allowance.allows_ref("refs/tags/v1"))


class ActorIdentityTest(unittest.TestCase):
    def test_valid_actor(self) -> None:
        actor = ActorIdentity(actor_id=1, login="someone")
        self.assertEqual(actor.login, "someone")

    def test_bot_login_shape_accepted_as_display(self) -> None:
        self.assertEqual(ActorIdentity(actor_id=41898282, login=FORGED_BOT).login, FORGED_BOT)

    def test_invalid_actor_id(self) -> None:
        for actor_id in (0, -1, True, "1", None):
            with self.subTest(actor_id=actor_id):
                with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
                    ActorIdentity(actor_id=actor_id, login="someone")  # type: ignore[arg-type]

    def test_invalid_login(self) -> None:
        for login in ("", "with space", "line\nbreak", "x" * 60, "<script>", "na\u202eme"):
            with self.subTest(login=login):
                with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
                    ActorIdentity(actor_id=1, login=login)


class IssueAuthorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()

    def test_maintainer_actor_id_trusted(self) -> None:
        author = validate_issue_author(make_issue_metadata(actor_id=MAINTAINER_ACTOR_ID), self.config)
        self.assertIs(author.kind, AuthorKind.MAINTAINER)
        self.assertFalse(author.requires_scanner_provenance)

    def test_second_maintainer_id_trusted(self) -> None:
        author = validate_issue_author(make_issue_metadata(actor_id=SECOND_MAINTAINER_ACTOR_ID), self.config)
        self.assertIs(author.kind, AuthorKind.MAINTAINER)

    def test_contributor_rejected(self) -> None:
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            validate_issue_author(make_issue_metadata(actor_id=12345, login="random-user"), self.config)

    def test_forged_bot_login_rejected(self) -> None:
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            validate_issue_author(make_issue_metadata(actor_id=1, login=FORGED_BOT), self.config)

    def test_forged_labels_do_not_authorize(self) -> None:
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            validate_issue_author(
                make_issue_metadata(actor_id=12345, login="random-user", labels=("trusted", "maintainer", "bot")),
                self.config,
            )

    def test_maintainer_trusted_regardless_of_login(self) -> None:
        author = validate_issue_author(
            make_issue_metadata(actor_id=MAINTAINER_ACTOR_ID, login=FORGED_BOT), self.config
        )
        self.assertIs(author.kind, AuthorKind.MAINTAINER)

    def test_scanner_actor_needs_provenance(self) -> None:
        author = validate_issue_author(
            make_issue_metadata(actor_id=SCANNER_RUNNER_ACTOR_ID, login=FORGED_BOT), self.config
        )
        self.assertIs(author.kind, AuthorKind.SCANNER)
        self.assertTrue(author.requires_scanner_provenance)

    def test_repository_id_mismatch(self) -> None:
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            validate_issue_author(make_issue_metadata(repo_id=1), self.config)

    def test_repository_name_mismatch(self) -> None:
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            validate_issue_author(make_issue_metadata(repo_full_name="Example/Other"), self.config)

    def test_invalid_issue_identity(self) -> None:
        for overrides in ({"issue_id": 0}, {"issue_number": 0}, {"state": "archived"}):
            with self.subTest(**overrides):
                with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
                    validate_issue_author(make_issue_metadata(**overrides), self.config)

    def test_meta_type(self) -> None:
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            validate_issue_author({"repo_id": 4242}, self.config)  # type: ignore[arg-type]

    def test_config_type(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID):
            validate_issue_author(make_issue_metadata(), {"repo_id": 4242})  # type: ignore[arg-type]


class TaskRepositoryAndUpstreamTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()

    def test_target_repository_matches(self) -> None:
        self.assertEqual(validate_task_repository(make_task(), self.config), REPO_FULL_NAME)

    def test_target_repository_mismatch(self) -> None:
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            validate_task_repository(make_task(target_repo="Example/Other"), self.config)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            validate_task_repository({"repository": ""}, self.config)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            validate_task_repository({}, self.config)

    def test_allowed_upstream_returned(self) -> None:
        allowance = validate_upstream(make_task(), self.config)
        self.assertEqual(allowance, self.config.upstreams[0])

    def test_null_baseline_allowed(self) -> None:
        task = make_task(from_sha=None, compare_url="https://github.com/Example/Upstream/compare/main")
        validate_upstream(task, self.config)

    def test_unknown_upstream_repository(self) -> None:
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(upstream_repo="Example/OtherUpstream"), self.config)

    def test_unknown_upstream_ref(self) -> None:
        config = make_trusted_config(
            upstreams=[{"repository": "Example/Upstream", "ref_prefix": "refs/tags/", "shas": ["a" * 40, "b" * 40]}]
        )
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(), config)

    def test_unknown_upstream_sha(self) -> None:
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(from_sha="d" * 40), self.config)
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(to_sha="e" * 40, commits=("e" * 40,)), self.config)

    def test_source_not_upstream(self) -> None:
        task = make_task()
        task["source"] = "maintainer"
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(task, self.config)

    def test_type_not_upstream(self) -> None:
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(task_type="feature"), self.config)

    def test_missing_upstream_section(self) -> None:
        task = make_task()
        task.pop("upstream")
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(task, self.config)

    def test_malformed_ref(self) -> None:
        with expect_reason(IntakeReason.REF_INVALID):
            validate_upstream(make_task(ref="main"), self.config)

    def test_no_allowlist(self) -> None:
        with expect_reason(IntakeReason.UPSTREAM_NOT_ALLOWED):
            validate_upstream(make_task(), make_trusted_config(upstreams=[]))


class ScannerProvenanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()

    def _expect_mismatch(
        self,
        *,
        run: dict | None = None,
        ledger: dict | None = None,
        record: dict | None = None,
        config: TrustedConfig | None = None,
    ) -> None:
        ledger_entry = make_ledger_entry(**(ledger or {}))
        record_obj = make_scanner_record(ledger=ledger_entry, **(record or {}))
        run_obj = make_run_evidence(**(run or {}))
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance(record_obj, run_obj, ledger_entry, config or self.config)

    def test_full_match_returns_ledger_bundle(self) -> None:
        ledger_entry = make_ledger_entry()
        provenance = validate_scanner_provenance(
            make_scanner_record(ledger=ledger_entry), make_run_evidence(), ledger_entry, self.config
        )
        self.assertEqual(provenance.task_id, ledger_entry.task_id)
        self.assertEqual(provenance.run_id, ledger_entry.run_id)
        self.assertEqual(provenance.run_attempt, ledger_entry.run_attempt)
        self.assertEqual(provenance.body_sha256, ledger_entry.body_sha256)
        self.assertEqual(provenance.target_repo_id, ledger_entry.target_repo_id)
        self.assertEqual(provenance.target_issue_number, ledger_entry.target_issue_number)
        self.assertEqual(provenance.workflow_path, ledger_entry.workflow_path)
        self.assertEqual(provenance.workflow_ref, ledger_entry.workflow_ref)
        self.assertEqual(provenance.actor_id, ledger_entry.actor_id)
        self.assertEqual(provenance.app_id, ledger_entry.app_id)
        self.assertEqual(provenance.actor_id, SCANNER_RUNNER_ACTOR_ID)
        self.assertEqual(provenance.event, ledger_entry.event)

    def test_run_field_mismatches(self) -> None:
        cases = {
            "source_repo_id": {"source_repo_id": 1},
            "workflow_id": {"workflow_id": 1},
            "workflow_path": {"workflow_path": ".github/workflows/other.yml"},
            "workflow_ref": {"workflow_ref": "refs/heads/other"},
            "run_id": {"run_id": 1},
            "run_attempt": {"run_attempt": 1},
            "head_sha": {"head_sha": "d" * 40},
            "actor": {"actor_actor_id": 1},
            "app_id": {"app_id": 1},
            "event": {"event": "push"},
            "issue_number": {"issue_number": 8},
            "conclusion": {"conclusion": "failure"},
        }
        for name, overrides in cases.items():
            with self.subTest(field=name):
                self._expect_mismatch(run=overrides)

    def test_ledger_field_mismatches(self) -> None:
        cases = {
            "source_repo_id": {"source_repo_id": 1},
            "workflow_id": {"workflow_id": 1},
            "run_id": {"run_id": 1},
            "run_attempt": {"run_attempt": 1},
            "source_sha": {"source_sha": "d" * 40},
            "workflow_path": {"workflow_path": ".github/workflows/other.yml"},
            "workflow_ref": {"workflow_ref": "refs/heads/other"},
            "actor_id": {"actor_id": 1},
            "app_id": {"app_id": 1},
            "target_issue_number": {"target_issue_number": 8},
            "target_issue_number_zero": {"target_issue_number": 0},
            "target_repository": {"target_repository": "Example/Other"},
            "target_repo_id": {"target_repo_id": 1},
            "body_sha256_format": {"body_sha256": "not-a-digest"},
            "task_id_format": {"task_id": "task-not-hex"},
        }
        for name, overrides in cases.items():
            with self.subTest(field=name):
                self._expect_mismatch(ledger=overrides)

    def test_record_field_mismatches(self) -> None:
        cases = {
            "task_id": {"task_id": "task-" + "2" * 64},
            "target_repository": {"target_repository": "Example/Other"},
            "body_sha256": {"body_sha256": "e" * 64},
            "source_sha": {"source_sha": "d" * 40},
        }
        for name, overrides in cases.items():
            with self.subTest(field=name):
                self._expect_mismatch(record=overrides)

    def test_trusted_config_difference(self) -> None:
        self._expect_mismatch(config=make_trusted_config(scanner={"repo_id": 9999}))
        self._expect_mismatch(config=make_trusted_config(scanner={"app_id": 9999}))
        self._expect_mismatch(config=make_trusted_config(scanner={"workflow_id": 9999}))

    def test_disallowed_event(self) -> None:
        ledger_entry = make_ledger_entry(event="push")
        run = make_run_evidence(event="push")
        record = make_scanner_record(ledger=ledger_entry)
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance(record, run, ledger_entry, self.config)

    def test_matching_body_digests_with_trailing_newline_are_rejected(self) -> None:
        digest = make_ledger_entry().body_sha256
        self._expect_mismatch(ledger={"body_sha256": digest + "\n"})

    def test_matching_source_shas_with_trailing_newline_are_rejected(self) -> None:
        sha = make_run_evidence().head_sha + "\n"
        self._expect_mismatch(run={"head_sha": sha}, ledger={"source_sha": sha})

    def test_matching_unhashable_events_are_rejected(self) -> None:
        event = [make_run_evidence().event]
        self._expect_mismatch(run={"event": event}, ledger={"event": event})

    def test_matching_task_ids_with_trailing_newline_are_rejected(self) -> None:
        task_id = make_ledger_entry().task_id + "\n"
        self._expect_mismatch(ledger={"task_id": task_id})

    def test_text_subclasses_are_rejected_before_provenance_comparison(self) -> None:
        class StringValue(str):
            pass

        run = make_run_evidence()
        ledger = make_ledger_entry()
        record = make_scanner_record()
        for subject, raw, names in (
            ("run", run, ("workflow_path", "workflow_ref", "head_sha", "event", "conclusion")),
            ("ledger", ledger, (
                "workflow_path", "workflow_ref", "source_sha", "event",
                "task_id", "target_repository", "body_sha256",
            )),
            ("record", record, ("task_id", "target_repository", "body_sha256", "source_sha")),
        ):
            for name in names:
                with self.subTest(subject=subject, field=name):
                    overrides = {subject: {name: StringValue(getattr(raw, name))}}
                    if subject == "ledger" and hasattr(record, name):
                        overrides["record"] = {name: getattr(record, name)}
                    self._expect_mismatch(**overrides)

    def test_type_failures(self) -> None:
        ledger_entry = make_ledger_entry()
        record = make_scanner_record(ledger=ledger_entry)
        run = make_run_evidence()
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance(record, "run", ledger_entry, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance(record, run, "ledger", self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance("record", run, ledger_entry, self.config)  # type: ignore[arg-type]
        with expect_reason(IntakeReason.CONFIG_INVALID):
            validate_scanner_provenance(record, run, ledger_entry, "config")  # type: ignore[arg-type]

    def test_dataclass_types_are_distinct(self) -> None:
        run: ScanRunEvidence = make_run_evidence()
        self.assertIsInstance(make_scanner_record(), ScannerTaskRecord)
        self.assertIsInstance(run.actor, ActorIdentity)
        self.assertIsInstance(self.config.scanner, ScannerIdentity)


class ScannerIssueBindingTest(unittest.TestCase):
    """A02-03: the attestation must be bound to this Issue, not just this repo."""

    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.ledger_entry = make_ledger_entry()
        self.record = make_scanner_record(ledger=self.ledger_entry)
        self.run = make_run_evidence()

    def test_other_issue_metadata_rejected(self) -> None:
        meta = make_issue_metadata(issue_number=8, actor_id=SCANNER_RUNNER_ACTOR_ID)
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            authorize_scanner_issue(meta, self.record, self.run, self.ledger_entry, self.config)

    def test_matching_issue_passes(self) -> None:
        meta = make_issue_metadata(
            issue_number=self.ledger_entry.target_issue_number,
            actor_id=SCANNER_RUNNER_ACTOR_ID,
        )
        provenance = authorize_scanner_issue(
            meta, self.record, self.run, self.ledger_entry, self.config
        )
        self.assertEqual(provenance.target_issue_number, meta.issue_number)


class ScannerCompositeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = make_trusted_config()
        self.ledger_entry = make_ledger_entry()
        self.record = make_scanner_record(ledger=self.ledger_entry)
        self.run = make_run_evidence()

    def test_scanner_issue_with_full_provenance_passes(self) -> None:
        meta = make_issue_metadata(actor_id=SCANNER_RUNNER_ACTOR_ID, login=FORGED_BOT)
        provenance = authorize_scanner_issue(meta, self.record, self.run, self.ledger_entry, self.config)
        self.assertEqual(provenance.task_id, self.ledger_entry.task_id)

    def test_maintainer_issue_cannot_use_scanner_path(self) -> None:
        meta = make_issue_metadata(actor_id=MAINTAINER_ACTOR_ID)
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            authorize_scanner_issue(meta, self.record, self.run, self.ledger_entry, self.config)

    def test_bot_name_with_untrusted_id_rejected(self) -> None:
        meta = make_issue_metadata(actor_id=1, login=FORGED_BOT)
        with expect_reason(IntakeReason.AUTHOR_NOT_TRUSTED):
            authorize_scanner_issue(meta, self.record, self.run, self.ledger_entry, self.config)

    def test_trusted_machine_actor_without_matching_ledger_rejected(self) -> None:
        meta = make_issue_metadata(actor_id=SCANNER_RUNNER_ACTOR_ID, login=FORGED_BOT)
        broken_run = make_run_evidence(run_attempt=9)
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            authorize_scanner_issue(meta, self.record, broken_run, self.ledger_entry, self.config)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


def _provenance() -> "ScannerProvenance":
    from .helpers import make_scanner_provenance_for as build

    verified, fingerprint = make_bundle()
    return build(verified, fingerprint)


class ScannerProvenanceCapabilityTest(unittest.TestCase):
    """A02-03: provenance is a non-forgeable capability, not a value object."""

    def setUp(self) -> None:
        self.provenance = _provenance()

    def test_direct_construction_rejected(self) -> None:
        with self.assertRaises(TypeError):
            ScannerProvenance()  # type: ignore[call-arg]

    def test_copy_and_pickle_rejected(self) -> None:
        with self.assertRaises(TypeError):
            copy.copy(self.provenance)
        with self.assertRaises(TypeError):
            copy.deepcopy(self.provenance)
        with self.assertRaises(TypeError):
            pickle.dumps(self.provenance)
        with self.assertRaises(TypeError):
            dataclasses.replace(self.provenance)

    def test_attribute_assignment_rejected(self) -> None:
        with self.assertRaises(TypeError):
            self.provenance.task_id = "task-" + "0" * 64  # type: ignore[misc]

    def test_fields_are_attested(self) -> None:
        fields = require_scanner_provenance_fields(self.provenance)
        self.assertEqual(fields["task_id"], self.provenance.task_id)
        forged = dict(fields)
        forged["task_id"] = "task-" + "0" * 64
        object.__setattr__(self.provenance, "_fields", forged)
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH) as _:
            require_scanner_provenance_fields(self.provenance)

    def test_forged_mapping_rejected(self) -> None:
        with self.assertRaises(IntakeError):
            require_scanner_provenance_fields({"task_id": "task-" + "0" * 64})
        with self.assertRaises(IntakeError):
            require_scanner_provenance_fields(None)

    def test_corrupt_provenance_signature_rejected(self) -> None:
        signature = object.__getattribute__(self.provenance, "_signature")
        object.__setattr__(self.provenance, "_signature", signature + "\n")
        with self.assertRaises(IntakeError) as ctx:
            require_scanner_provenance_fields(self.provenance)
        self.assertIs(ctx.exception.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(ctx.exception.detail, "provenance_corrupt")

    def test_provenance_missing_field_mapping_rejected(self) -> None:
        fields = dict(require_scanner_provenance_fields(self.provenance))
        del fields["run_id"]
        object.__setattr__(self.provenance, "_fields", fields)
        with self.assertRaises(IntakeError) as ctx:
            try:
                require_scanner_provenance_fields(self.provenance)
            except KeyError:
                self.fail("scanner attestation validation leaked KeyError")
        self.assertIs(ctx.exception.reason, IntakeReason.SCANNER_PROVENANCE_MISMATCH)
        self.assertEqual(ctx.exception.detail, "provenance_corrupt")

    def test_provenance_rejects_float_ledger_run_fields(self) -> None:
        for field in ("run_id", "run_attempt"):
            with self.subTest(field=field):
                ledger = make_ledger_entry()
                run = make_run_evidence()
                record = make_scanner_record(ledger=ledger)
                config = make_trusted_config()
                validate_scanner_provenance(record, run, ledger, config)
                object.__setattr__(ledger, field, float(getattr(ledger, field)))
                with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
                    validate_scanner_provenance(record, run, ledger, config)

    def test_provenance_rejects_malformed_run_actor_id(self) -> None:
        for actor_id in (float(SCANNER_RUNNER_ACTOR_ID), None):
            with self.subTest(actor_id=actor_id):
                ledger = make_ledger_entry()
                run = make_run_evidence()
                record = make_scanner_record(ledger=ledger)
                config = make_trusted_config()
                validate_scanner_provenance(record, run, ledger, config)
                if actor_id is None:
                    object.__delattr__(run.actor, "actor_id")
                else:
                    object.__setattr__(run.actor, "actor_id", actor_id)
                with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
                    validate_scanner_provenance(record, run, ledger, config)

    def test_provenance_rejects_float_numeric_ids(self) -> None:
        config = make_trusted_config()
        verified, fingerprint = make_bundle()
        ledger = make_ledger_entry(
            task_id=verified.task_id,
            body_sha256=fingerprint.body_sha256,
            target_issue_number=fingerprint.issue_number,
        )
        run = make_run_evidence(issue_number=fingerprint.issue_number)
        record = make_scanner_record(ledger=ledger)
        scanner = config.scanner
        mutations = (
            (run, "workflow_id", float(scanner.workflow_id)),
            (run, "app_id", float(scanner.app_id)),
            (run, "source_repo_id", float(scanner.repo_id)),
            (ledger, "workflow_id", float(scanner.workflow_id)),
            (ledger, "app_id", float(scanner.app_id)),
            (ledger, "actor_id", float(scanner.runner_actor_id)),
            (ledger, "target_repo_id", float(config.repo_id)),
        )
        for target, field, value in mutations:
            with self.subTest(field=field):
                original = getattr(target, field)
                object.__setattr__(target, field, value)
                try:
                    with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
                        validate_scanner_provenance(record, run, ledger, config)
                finally:
                    object.__setattr__(target, field, original)

    def test_provenance_rejects_incomplete_exact_type_run(self) -> None:
        config = make_trusted_config()
        verified, fingerprint = make_bundle()
        ledger = make_ledger_entry(
            task_id=verified.task_id,
            body_sha256=fingerprint.body_sha256,
            target_issue_number=fingerprint.issue_number,
        )
        run = object.__new__(ScanRunEvidence)
        record = make_scanner_record(ledger=ledger)
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            validate_scanner_provenance(record, run, ledger, config)

    def test_authorize_scanner_issue_returns_attested_capability(self) -> None:
        from .helpers import make_issue_metadata

        verified, fingerprint = make_bundle()
        ledger = make_ledger_entry(
            task_id=verified.task_id,
            body_sha256=fingerprint.body_sha256,
            target_issue_number=fingerprint.issue_number,
        )
        run = make_run_evidence(issue_number=fingerprint.issue_number)
        record = make_scanner_record(ledger=ledger)
        meta = make_issue_metadata(
            actor_id=SCANNER_RUNNER_ACTOR_ID, login="github-actions[bot]"
        )
        provenance = authorize_scanner_issue(
            meta, record, run, ledger, make_trusted_config()
        )
        self.assertIsInstance(provenance, ScannerProvenance)
        fields = require_scanner_provenance_fields(provenance)
        self.assertEqual(fields["target_issue_number"], meta.issue_number)
        self.assertEqual(fields["target_repo_id"], meta.repo_id)

    def test_attestation_bound_to_exact_issue(self) -> None:
        from .helpers import make_issue_metadata

        verified, fingerprint = make_bundle()
        ledger = make_ledger_entry(
            task_id=verified.task_id,
            body_sha256=fingerprint.body_sha256,
            target_issue_number=fingerprint.issue_number,
        )
        run = make_run_evidence(issue_number=fingerprint.issue_number)
        record = make_scanner_record(ledger=ledger)
        meta = make_issue_metadata(
            actor_id=SCANNER_RUNNER_ACTOR_ID, login="github-actions[bot]"
        )
        authorize_scanner_issue(meta, record, run, ledger, make_trusted_config())
        other_meta = make_issue_metadata(
            issue_number=meta.issue_number + 1,
            actor_id=SCANNER_RUNNER_ACTOR_ID,
            login="github-actions[bot]",
        )
        with expect_reason(IntakeReason.SCANNER_PROVENANCE_MISMATCH):
            authorize_scanner_issue(
                other_meta, record, run, ledger, make_trusted_config()
            )


class TrustedConfigFingerprintTest(unittest.TestCase):
    """A02-01: the verification-time policy/allowlist binding is stable."""

    def test_fingerprint_is_deterministic_and_order_insensitive(self) -> None:
        first = make_trusted_config()
        second = make_trusted_config(
            upstreams=list(reversed([dict(item) for item in [{"repository": a.repository, "ref_prefix": a.ref_prefix, "shas": sorted(a.shas)} for a in first.upstreams]]))
        )
        self.assertEqual(trusted_config_fingerprint(first), trusted_config_fingerprint(second))

    def test_fingerprint_changes_with_every_anchor(self) -> None:
        base = make_trusted_config()
        baseline = trusted_config_fingerprint(base)
        variants = (
            make_trusted_config(policy_revision=base.policy_revision + 1),
            make_trusted_config(maintainer_actor_ids=(MAINTAINER_ACTOR_ID,)),
            make_trusted_config(scanner={"workflow_id": 999}),
            make_trusted_config(
                upstreams=[
                    {
                        "repository": "Example/Upstream",
                        "ref_prefix": "refs/heads/",
                        "shas": ["a" * 40, "b" * 40, "c" * 40],
                    }
                ]
            ),
            make_trusted_config(repo_id=base.repo_id + 1),
        )
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertNotEqual(baseline, trusted_config_fingerprint(variant))

    def test_overlapping_scanner_and_maintainer_identity_rejected(self) -> None:
        with expect_reason(IntakeReason.CONFIG_INVALID) as _:
            make_trusted_config(
                maintainer_actor_ids=(MAINTAINER_ACTOR_ID, SCANNER_RUNNER_ACTOR_ID)
            )
