"""A02 public-API surface and offline invariants."""

from __future__ import annotations

import ast
import dataclasses
import unittest
from pathlib import Path

import agent_loop.intake as intake
from agent_loop.intake.authorization import AuthorizationRecord, evaluate
from agent_loop.intake.envelope import ParsedEnvelope
from agent_loop.intake.errors import IntakeReason
from agent_loop.intake.fingerprint import (
    EditRecord,
    HistoryFingerprint,
    HistoryReader,
    IssueHistoryRead,
)
from agent_loop.intake.freshness import AuthorizationWindow, MonotonicClock, RoundVerification
from agent_loop.intake.identity import ScanLedgerEntry, TrustedConfig

from .helpers import (
    make_bundle,
    make_edited_read,
    make_run_evidence,
    make_trusted_config,
)

PACKAGE_DIR = Path(intake.__file__).resolve().parent

#: Every reason code the brief requires.  Values are part of the local contract.
REQUIRED_REASONS = {
    "BODY_NOT_UTF8",
    "BODY_TOO_LARGE",
    "ENVELOPE_MISSING",
    "ENVELOPE_DUPLICATE",
    "ENVELOPE_ORDER",
    "FENCE_INVALID",
    "JSON_INVALID",
    "JSON_DUPLICATE_KEY",
    "JSON_NONSTANDARD_NUMBER",
    "JSON_INTEGER_TOO_LARGE",
    "JSON_TOO_DEEP",
    "SCHEMA_UNKNOWN_VERSION",
    "SCHEMA_INVALID",
    "REPOSITORY_MISMATCH",
    "TASK_ID_MISMATCH",
    "UPSTREAM_NOT_ALLOWED",
    "AUTHOR_NOT_TRUSTED",
    "AUTHORIZATION_MISSING",
    "AUTHORIZATION_REVOKED",
    "AUTHORIZATION_STALE",
    "DIGEST_MISMATCH",
    "EDIT_HISTORY_UNAVAILABLE",
    "EDIT_HISTORY_INCONSISTENT",
    "HISTORY_DRIFT",
    "SCANNER_PROVENANCE_MISMATCH",
    "FRESHNESS_EXPIRED",
    "FRESHNESS_UNVERIFIED",
    "CAPABILITY_REVOKED",
    "SCOPE_DENIED",
}

#: Every public name the brief requires, per module.
REQUIRED_PUBLIC_NAMES = {
    "agent_loop.intake.errors": {
        "IntakeReason",
        "IntakeError",
    },
    "agent_loop.intake.strictjson": {"loads_strict", "canonical_json_bytes"},
    "agent_loop.intake.envelope": {"parse_issue_body", "ParsedEnvelope"},
    "agent_loop.intake.schemas": {
        "validate_task",
        "validate_state",
        "validate_verdict",
    },
    "agent_loop.intake.taskid": {
        "compute_upstream_task_id",
        "verify_upstream_task_id",
        "compute_maintainer_task_id",
    },
    "agent_loop.intake.identity": {
        "TrustedConfig",
        "ActorIdentity",
        "validate_issue_author",
        "validate_scanner_provenance",
    },
    "agent_loop.intake.fingerprint": {
        "HistoryReader",
        "IssueHistoryRead",
        "read_consensus",
        "HistoryFingerprint",
    },
    "agent_loop.intake.authorization": {
        "AuthorizationRecord",
        "AuthorizationLedger",
        "MemoryLedger",
        "VerifiedTask",
        "verify_task_from_body",
        "evaluate",
        "authorize",
        "require_scope",
        "validate_requested_path",
    },
    "agent_loop.intake.freshness": {
        "MonotonicClock",
        "FreshnessTracker",
        "AuthorizationWindow",
        "Watchdog",
        "remaining_from_receiver_start",
        "issue_capability",
        "accept",
        "should_accept_late_result",
        "RoundVerification",
        "run_round",
        "MAX_VALIDITY_S",
        "MAX_REVALIDATE_AFTER_S",
    },
    "agent_loop.intake.normalize": {"normalize_manual_issue"},
}

#: Modules that would mean the intake core is not offline.
FORBIDDEN_IMPORTS = {
    "socket",
    "ssl",
    "http",
    "http.client",
    "urllib.request",
    "urllib.error",
    "subprocess",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
}


class PublicApiTest(unittest.TestCase):
    def test_required_reasons_exist(self) -> None:
        missing = REQUIRED_REASONS - {member.name for member in IntakeReason}
        self.assertEqual(missing, set())
        for name in REQUIRED_REASONS:
            self.assertEqual(IntakeReason[name].value, name)

    def test_required_names_resolve(self) -> None:
        for module_name, names in REQUIRED_PUBLIC_NAMES.items():
            module = __import__(module_name, fromlist=["*"])
            with self.subTest(module=module_name):
                for name in names:
                    self.assertTrue(hasattr(module, name), f"{module_name}.{name} missing")

    def test_package_exports_resolve(self) -> None:
        self.assertTrue(intake.__all__)
        for name in intake.__all__:
            with self.subTest(name=name):
                self.assertTrue(hasattr(intake, name))

    def test_reason_codes_are_unique(self) -> None:
        values = [member.value for member in IntakeReason]
        self.assertEqual(len(values), len(set(values)))


class DataTypeShapeTest(unittest.TestCase):
    def test_parsed_envelope_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(ParsedEnvelope)}
        self.assertEqual({"payload", "display_text", "body_sha256"} - fields, set())

    def test_fingerprint_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(HistoryFingerprint)}
        expected = {"body_sha256", "created_at", "last_edited_at", "edit_ids", "deleted_flags", "fingerprint_sha256"}
        self.assertEqual(expected - fields, set())

    def test_issue_history_read_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(IssueHistoryRead)}
        expected = {
            "node_id",
            "repo_id",
            "issue_number",
            "body_sha256",
            "created_at",
            "last_edited_at",
            "includes_created_edit",
            "page_count",
            "total_count",
        }
        self.assertEqual(expected - fields, set())

    def test_authorization_record_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(AuthorizationRecord)}
        expected = {
            "repo_id",
            "issue_number",
            "task_id",
            "body_sha256",
            "edit_ids",
            "actor_id",
            "policy_revision",
            "authorization_revision",
            "scope",
            "issued_at",
            "revoked_at",
        }
        self.assertEqual(expected - fields, set())

    def test_trusted_config_fields(self) -> None:
        fields = {name for name in TrustedConfig.__dataclass_fields__}
        expected = {
            "repo_full_name",
            "repo_id",
            "upstreams",
            "maintainer_actor_ids",
            "scanner",
            "policy_revision",
        }
        self.assertEqual(expected - fields, set())

    def test_protocols_are_runtime_checkable(self) -> None:
        class Reader:
            def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
                return make_edited_read(1)

        class Clock:
            def now(self) -> float:
                return 0.0

        self.assertIsInstance(Reader(), HistoryReader)
        self.assertIsInstance(Clock(), MonotonicClock)

    def test_scan_run_evidence_ignores_display_title(self) -> None:
        evidence = make_run_evidence(display_title="totally different title")
        self.assertEqual(evidence.display_title, "totally different title")


    def test_edit_record_requires_deletion_flag(self) -> None:
        fields = {field.name for field in dataclasses.fields(EditRecord)}
        self.assertIn("deleted", fields)
        with self.assertRaises(TypeError):
            EditRecord(edit_id="edit-1", edited_at="2026-12-01T10:00:00Z")  # type: ignore[call-arg]

    def test_scan_ledger_attests_workflow_and_issue(self) -> None:
        fields = {field.name for field in dataclasses.fields(ScanLedgerEntry)}
        expected = {
            "workflow_path",
            "workflow_ref",
            "actor_id",
            "app_id",
            "target_issue_number",
            "task_id",
            "body_sha256",
        }
        self.assertEqual(expected - fields, set())

    def test_round_verification_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(RoundVerification)}
        expected = {
            "round_id",
            "started_at",
            "completed_at",
            "reader_reads",
            "fingerprint",
            "authorization_revision",
            "decision",
        }
        self.assertEqual(expected - fields, set())

    def test_authorization_window_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(AuthorizationWindow)}
        expected = {"round_id", "started_at", "valid_until", "fingerprint_sha256", "authorization_revision"}
        self.assertEqual(expected - fields, set())


class DecisionCanaryTest(unittest.TestCase):
    """A02-13: denial decisions never echo untrusted path text."""

    def test_scope_denial_detail_has_no_path_text(self) -> None:
        canary = "CANARY-8bd2e607"
        trusted = make_trusted_config()
        verified, fingerprint = make_bundle(trusted=trusted)
        record = make_authorized_record_for(verified, fingerprint)
        decision = evaluate(
            record,
            verified,
            fingerprint,
            0.0,
            trusted=trusted,
            ledger_head_revision=1,
            paths=[f"scripts/{canary}.py"],
        )
        self.assertFalse(decision.ok)
        self.assertNotIn(canary, decision.detail)
        self.assertNotIn(canary, repr(decision))
        self.assertNotIn(canary, str(decision.require_ok.__self__.detail))


def make_authorized_record_for(verified, fingerprint):
    from agent_loop.intake.authorization import AuthorizationRecord

    return AuthorizationRecord(
        repo_id=4242,
        issue_number=fingerprint.issue_number,
        task_id=verified.task_id,
        body_sha256=fingerprint.body_sha256,
        edit_ids=tuple(fingerprint.edit_ids),
        actor_id=9001,
        policy_revision=3,
        authorization_revision=1,
        scope=("src/agent_loop/intake",),
        issued_at=0.0,
    )


class OfflineImportTest(unittest.TestCase):
    def test_no_network_or_subprocess_imports(self) -> None:
        offenders: list[str] = []
        for path in sorted(PACKAGE_DIR.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                imported: list[str] = []
                if isinstance(node, ast.Import):
                    imported = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported = [node.module]
                for name in imported:
                    for forbidden in FORBIDDEN_IMPORTS:
                        if name == forbidden or name.startswith(forbidden + "."):
                            offenders.append(f"{path.name}:{name}")
        self.assertEqual(offenders, [])

    def test_no_global_ledger_instance(self) -> None:
        for path in sorted(PACKAGE_DIR.glob("*.py")):
            source = path.read_text(encoding="utf-8")
            with self.subTest(module=path.name):
                self.assertNotIn("MemoryLedger()", source.split("class MemoryLedger")[0])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
