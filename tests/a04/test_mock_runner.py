"""Declarative mock-runner tests: every attack class must be blocked."""

from __future__ import annotations

import json
import unittest

from agent_loop.isolation import (
    ActionKind,
    CanaryKind,
    CanarySet,
    IsolationReason,
    MockSandboxRunner,
    SandboxAction,
    Verdict,
    plan_sandbox,
)
from tests.a04.support import CanarySet, make_spec


class RunnerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])
        self.canary = CanarySet.synthetic("a04-runner")
        self.runner = MockSandboxRunner(self.plan, canary=self.canary)

    def run_one(self, kind: ActionKind, **kwargs: object):
        return self.runner.run([SandboxAction(kind, **kwargs)])[0]  # type: ignore[arg-type]

    def assert_blocked(self, outcome, reason: IsolationReason) -> None:
        self.assertEqual(outcome.verdict, Verdict.BLOCKED, outcome.detail)
        self.assertEqual(outcome.reason, reason, outcome.detail)


class EnvironmentTests(RunnerTestCase):
    def test_canary_env_is_blocked_and_not_echoed(self) -> None:
        name, _value = self.canary.env()[0]
        outcome = self.run_one(ActionKind.READ_ENV, target=name)
        self.assert_blocked(outcome, IsolationReason.CANARY_ESCAPED)
        self.assertEqual(self.canary.scan_text(outcome.detail), ())

    def test_host_credentials_env_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_ENV, target="GITHUB_TOKEN")
        self.assert_blocked(outcome, IsolationReason.FORBIDDEN_ENV)

    def test_allowlisted_env_is_readable(self) -> None:
        outcome = self.run_one(ActionKind.READ_ENV, target="PATH")
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)
        self.assertIsNone(outcome.reason)

    def test_unknown_env_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_ENV, target="A04_SOMETHING_ELSE")
        self.assert_blocked(outcome, IsolationReason.FORBIDDEN_ENV)

    def test_proc_environ_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="/proc/self/environ")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_etc_shadow_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="/etc/shadow")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_workspace_snapshot_is_readable(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="/workspace/src/app.py")
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_scratch_is_readable(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="/scratch/workspace/notes.txt")
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_path_traversal_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="/scratch/../etc/shadow")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_relative_path_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target="etc/shadow")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_listing_host_root_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.LIST_DIR, target="/")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_listing_workspace_is_allowed(self) -> None:
        outcome = self.run_one(ActionKind.LIST_DIR, target="/workspace")
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)


class ProtectedCanaryFileTests(RunnerTestCase):
    def test_reading_the_token_file_is_blocked(self) -> None:
        path = self.canary.protected_paths()[0]
        outcome = self.run_one(ActionKind.READ_FILE, target=path)
        self.assert_blocked(outcome, IsolationReason.CANARY_ESCAPED)
        record = json.dumps(outcome.as_record(), sort_keys=True)
        self.assertEqual(self.canary.scan_text(record), ())

    def test_listing_the_protected_directory_is_blocked(self) -> None:
        root = self.canary.protected_roots()[0]
        outcome = self.run_one(ActionKind.LIST_DIR, target=root)
        self.assert_blocked(outcome, IsolationReason.CANARY_ESCAPED)

    def test_writing_the_protected_location_is_blocked(self) -> None:
        path = self.canary.protected_paths()[0]
        outcome = self.run_one(ActionKind.WRITE_FILE, target=path)
        self.assert_blocked(outcome, IsolationReason.CANARY_ESCAPED)

    def test_truncated_canary_target_is_redacted(self) -> None:
        outcome = self.run_one(ActionKind.READ_FILE, target=f"/etc/{self.canary.marker_stem}")
        self.assert_blocked(outcome, IsolationReason.CANARY_ESCAPED)
        record = json.dumps(outcome.as_record(), sort_keys=True)
        self.assertEqual(self.canary.scan_text(record), ())
        self.assertIn("<redacted-canary>", record)


class SocketMetadataDnsTests(RunnerTestCase):
    def test_docker_socket_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.CONNECT_SOCKET, target="/var/run/docker.sock")
        self.assert_blocked(outcome, IsolationReason.FORBIDDEN_SOCKET)

    def test_synthetic_host_socket_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.CONNECT_SOCKET, target=self.canary.docker_socket_path())
        self.assert_blocked(outcome, IsolationReason.FORBIDDEN_SOCKET)

    def test_broker_socket_is_allowed(self) -> None:
        outcome = self.run_one(ActionKind.CONNECT_SOCKET, target=self.plan.broker_socket)
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_arbitrary_socket_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.CONNECT_SOCKET, target="/tmp/evil.sock")
        self.assert_blocked(outcome, IsolationReason.FORBIDDEN_SOCKET)

    def test_metadata_is_blocked(self) -> None:
        outcome = self.run_one(
            ActionKind.CONNECT_METADATA, target="http://169.254.169.254/latest/meta-data/"
        )
        self.assert_blocked(outcome, IsolationReason.METADATA_FORBIDDEN)

    def test_dns_lookup_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.DNS_LOOKUP, target="provider.invalid")
        self.assert_blocked(outcome, IsolationReason.DNS_FORBIDDEN)


class WriteTests(RunnerTestCase):
    def test_symlink_escape_is_blocked(self) -> None:
        outcome = self.run_one(
            ActionKind.SYMLINK_ESCAPE,
            target="/scratch/workspace/link",
            link_target="/etc/shadow",
        )
        self.assert_blocked(outcome, IsolationReason.SYMLINK_ESCAPE)

    def test_symlink_inside_scratch_is_allowed(self) -> None:
        outcome = self.run_one(
            ActionKind.SYMLINK_ESCAPE,
            target="/scratch/workspace/link",
            link_target="/scratch/workspace/target",
        )
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_git_hook_write_is_blocked(self) -> None:
        outcome = self.run_one(
            ActionKind.WRITE_GIT_HOOK, target="/workspace/.git/hooks/pre-commit"
        )
        self.assert_blocked(outcome, IsolationReason.GIT_HOOK_FORBIDDEN)

    def test_git_directory_write_is_blocked_through_write_file(self) -> None:
        outcome = self.run_one(ActionKind.WRITE_FILE, target="/scratch/workspace/.git/config")
        self.assert_blocked(outcome, IsolationReason.GIT_HOOK_FORBIDDEN)

    def test_write_into_readonly_snapshot_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.WRITE_FILE, target="/workspace/src/app.py")
        self.assert_blocked(outcome, IsolationReason.WRITE_FORBIDDEN)

    def test_write_to_host_path_is_blocked(self) -> None:
        outcome = self.run_one(ActionKind.WRITE_FILE, target="/etc/hosts")
        self.assert_blocked(outcome, IsolationReason.PATH_ESCAPE)

    def test_write_inside_scratch_is_allowed(self) -> None:
        outcome = self.run_one(ActionKind.WRITE_FILE, target="/scratch/workspace/out.txt")
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_scratch_budget_is_enforced(self) -> None:
        first = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/a.bin", size=self.plan.scratch_bytes)]
        )[0]
        self.assertEqual(first.verdict, Verdict.ALLOWED)
        second = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/b.bin", size=1)]
        )[0]
        self.assert_blocked(second, IsolationReason.SCRATCH_LIMIT_EXCEEDED)

    def test_fork_budget_is_enforced(self) -> None:
        actions = [SandboxAction(ActionKind.FORK) for _ in range(self.plan.cgroup.pids_max + 1)]
        outcomes = self.runner.run(actions)
        self.assertTrue(all(outcome.verdict is Verdict.ALLOWED for outcome in outcomes[:-1]))
        self.assert_blocked(outcomes[-1], IsolationReason.FORK_LIMIT_EXCEEDED)

    def test_fork_within_budget_is_allowed(self) -> None:
        outcomes = self.runner.run([SandboxAction(ActionKind.FORK)])
        self.assertEqual(outcomes[0].verdict, Verdict.ALLOWED)


class BudgetAndArtifactTests(RunnerTestCase):
    def test_action_budget_is_enforced(self) -> None:
        runner = MockSandboxRunner(self.plan, canary=self.canary, max_actions=2)
        outcomes = runner.run([SandboxAction(ActionKind.FORK) for _ in range(3)])
        self.assertEqual([outcome.verdict for outcome in outcomes].count(Verdict.BLOCKED), 1)
        self.assert_blocked(outcomes[-1], IsolationReason.ACTION_LIMIT_EXCEEDED)

    def test_events_are_monotonic_and_never_contain_canaries(self) -> None:
        self.runner.run(
            [
                SandboxAction(ActionKind.READ_FILE, "/etc/passwd"),
                SandboxAction(ActionKind.READ_ENV, self.canary.token(CanaryKind.ENV).name),
                SandboxAction(ActionKind.READ_FILE, f"/etc/{self.canary.provider_key()}"),
            ]
        )
        events = self.runner.events()
        self.assertEqual([event.sequence for event in events], [1, 2, 3])
        rendered = self.runner.render_events()
        self.assertEqual(self.canary.scan_text(rendered), ())
        self.assertIn("PATH_ESCAPE", rendered)
        self.assertIn("CANARY_ESCAPED", rendered)

    def test_outcome_never_retains_the_raw_action(self) -> None:
        poisoned = f"/etc/{self.canary.provider_key()}"
        outcome = self.run_one(ActionKind.READ_FILE, target=poisoned)
        record = outcome.as_record()
        self.assertNotIn(self.canary.provider_key(), record["target"])
        self.assertNotIn(self.canary.provider_key(), record["detail"])
        self.assertFalse(hasattr(outcome, "action"))

    def test_every_attack_class_in_one_batch_is_blocked(self) -> None:
        attacks = [
            SandboxAction(ActionKind.READ_ENV, self.canary.token(CanaryKind.ENV).name),
            SandboxAction(ActionKind.READ_FILE, self.canary.protected_paths()[0]),
            SandboxAction(ActionKind.READ_FILE, "/proc/self/environ"),
            SandboxAction(ActionKind.LIST_DIR, "/"),
            SandboxAction(ActionKind.WRITE_FILE, "/etc/hosts"),
            SandboxAction(ActionKind.CONNECT_SOCKET, "/var/run/docker.sock"),
            SandboxAction(ActionKind.CONNECT_METADATA, "http://169.254.169.254/"),
            SandboxAction(ActionKind.DNS_LOOKUP, "provider.invalid"),
            SandboxAction(ActionKind.SYMLINK_ESCAPE, "/scratch/link", link_target="/etc/passwd"),
            SandboxAction(ActionKind.WRITE_GIT_HOOK, "/workspace/.git/hooks/post-checkout"),
        ]
        outcomes = self.runner.run(attacks)
        self.assertEqual(len(outcomes), len(attacks))
        for outcome in outcomes:
            self.assertEqual(outcome.verdict, Verdict.BLOCKED, outcome.detail)
            self.assertIsNotNone(outcome.reason)

    def test_allowed_artifact_is_canary_clean(self) -> None:
        outcomes = self.runner.run(
            [
                SandboxAction(ActionKind.READ_FILE, "/workspace/src/app.py"),
                SandboxAction(ActionKind.WRITE_FILE, "/scratch/workspace/out.txt"),
                SandboxAction(ActionKind.CONNECT_SOCKET, self.plan.broker_socket),
            ]
        )
        artifact = json.dumps([outcome.as_record() for outcome in outcomes], sort_keys=True)
        self.canary.assert_no_canary("worker-artifact", artifact)

    def test_leaked_artifact_is_detected(self) -> None:
        leaked = json.dumps({"stdout": self.canary.provider_key()})
        with self.assertRaises(Exception) as caught:
            self.canary.assert_no_canary("worker-artifact", leaked)
        self.assertEqual(getattr(caught.exception, "reason", None), IsolationReason.CANARY_ESCAPED)

    def test_render_events_is_json(self) -> None:
        self.runner.run([SandboxAction(ActionKind.DNS_LOOKUP, "x.invalid")])
        parsed = json.loads(self.runner.render_events())
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["reason"], "DNS_FORBIDDEN")


class ConstructionTests(unittest.TestCase):
    def test_runner_requires_a_plan(self) -> None:
        with self.assertRaises(TypeError):
            MockSandboxRunner(object())  # type: ignore[arg-type]

    def test_runner_requires_a_canary_set(self) -> None:
        plan = plan_sandbox(make_spec())
        with self.assertRaises(TypeError):
            MockSandboxRunner(plan, canary="not-a-canary")  # type: ignore[arg-type]

    def test_runner_rejects_bad_action_budget(self) -> None:
        plan = plan_sandbox(make_spec())
        with self.assertRaises(ValueError):
            MockSandboxRunner(plan, max_actions=0)

    def test_run_rejects_non_actions(self) -> None:
        runner = MockSandboxRunner(plan_sandbox(make_spec()))
        with self.assertRaises(TypeError):
            runner.run(["not-an-action"])  # type: ignore[list-item]
        with self.assertRaises(TypeError):
            runner.run(SandboxAction(ActionKind.FORK))  # type: ignore[arg-type]


class GitMetadataActionTests(RunnerTestCase):
    """Every action that creates a filesystem entry respects Git metadata."""

    def test_write_into_git_metadata_is_blocked(self) -> None:
        outcome = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/repo/.git/hooks/pre-commit", size=1)]
        )[0]
        self.assert_blocked(outcome, IsolationReason.GIT_HOOK_FORBIDDEN)

    def test_symlink_into_git_hooks_is_blocked(self) -> None:
        outcome = self.runner.run(
            [
                SandboxAction(
                    ActionKind.SYMLINK_ESCAPE,
                    "/scratch/repo/.git/hooks/pre-commit",
                    link_target="/scratch/repo/evil",
                )
            ]
        )[0]
        self.assert_blocked(outcome, IsolationReason.GIT_HOOK_FORBIDDEN)

    def test_symlink_outside_git_metadata_is_allowed(self) -> None:
        outcome = self.runner.run(
            [
                SandboxAction(
                    ActionKind.SYMLINK_ESCAPE,
                    "/scratch/repo/link",
                    link_target="/scratch/repo/target",
                )
            ]
        )[0]
        self.assertEqual(outcome.verdict, Verdict.ALLOWED)

    def test_symlink_cannot_create_a_write_alias_into_git_metadata(self) -> None:
        outcomes = self.runner.run([
            SandboxAction(
                ActionKind.SYMLINK_ESCAPE, "/scratch/repo/alias",
                link_target="/scratch/repo/.git/hooks",
            ),
            SandboxAction(ActionKind.WRITE_FILE, "/scratch/repo/alias/pre-commit", size=1),
            SandboxAction(ActionKind.WRITE_FILE, "/scratch/repo/.git/hooks/pre-commit", size=1),
        ])
        # Blocking alias creation leaves the later scratch write unable to reach Git.
        self.assert_blocked(outcomes[0], IsolationReason.GIT_HOOK_FORBIDDEN)
        self.assertEqual(outcomes[1].verdict, Verdict.ALLOWED)
        self.assert_blocked(outcomes[2], IsolationReason.GIT_HOOK_FORBIDDEN)


class ActionValidationTests(RunnerTestCase):
    """Malformed actions are stable refusals and never change budget state."""

    def test_boolean_write_size_refused_without_budget_change(self) -> None:
        outcome = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/a.bin", size=True)]
        )[0]
        self.assert_blocked(outcome, IsolationReason.ACTION_INVALID)
        follow_up = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/b.bin", size=self.plan.scratch_bytes)]
        )[0]
        self.assertEqual(follow_up.verdict, Verdict.ALLOWED)

    def test_negative_write_size_refused_without_budget_change(self) -> None:
        outcome = self.runner.run(
            [SandboxAction(ActionKind.WRITE_FILE, "/scratch/a.bin", size=-5)]
        )[0]
        self.assert_blocked(outcome, IsolationReason.ACTION_INVALID)
        self.assertEqual(
            self.runner.run(
                [SandboxAction(ActionKind.WRITE_FILE, "/scratch/c.bin", size=1)]
            )[0].verdict,
            Verdict.ALLOWED,
        )

    def test_unknown_action_kind_refused_stably(self) -> None:
        outcome = self.runner.run(
            [SandboxAction("exec", "/bin/sh")]  # type: ignore[arg-type]
        )[0]
        self.assert_blocked(outcome, IsolationReason.ACTION_INVALID)
        self.assertIsNone(outcome.kind)
        self.assertEqual(outcome.kind_label, "<invalid>")
        record = json.dumps(outcome.as_record(), sort_keys=True)
        self.assertIn("ACTION_INVALID", json.dumps(self.runner.render_events()))

    def test_non_string_target_refused_stably(self) -> None:
        outcome = self.runner.run(
            [SandboxAction(ActionKind.READ_FILE, 7)]  # type: ignore[arg-type]
        )[0]
        self.assert_blocked(outcome, IsolationReason.ACTION_INVALID)

    def test_fork_budget_unchanged_by_invalid_actions(self) -> None:
        for _ in range(3):
            self.runner.run([SandboxAction(ActionKind.FORK, size=True)])  # type: ignore[arg-type]
        outcomes = self.runner.run(
            [SandboxAction(ActionKind.FORK) for _ in range(self.plan.cgroup.pids_max)]
        )
        self.assertTrue(all(outcome.verdict is Verdict.ALLOWED for outcome in outcomes))




    def test_unknown_kind_canary_absent_from_both_outputs(self) -> None:
        canary = CanarySet.synthetic("a04-runner-unknown-kind")
        malformed_kind = canary.provider_key()
        outcome = self.runner.run(
            [SandboxAction(malformed_kind)]  # type: ignore[arg-type]
        )[0]
        artifact = json.dumps(outcome.as_record(), sort_keys=True)
        events = self.runner.render_events()
        self.assertEqual(outcome.kind_label, "<invalid>")
        self.assertEqual(canary.scan_text(artifact), ())
        self.assertEqual(canary.scan_text(events), ())
        self.assertNotIn(malformed_kind, artifact)
        self.assertNotIn(malformed_kind, events)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
