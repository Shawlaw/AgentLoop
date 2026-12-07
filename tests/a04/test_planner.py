"""Planner tests: argv, environment allowlist and shell-free payloads."""

from __future__ import annotations

import dataclasses
import shlex
import unittest

from agent_loop.isolation import (
    ENV_ALLOWLIST,
    FORBIDDEN_PATHS_REQUIRED,
    IsolationError,
    IsolationReason,
    MINIMAL_READONLY_BINDS,
    SAFE_ENV,
    SECCOMP_FD,
    SHELL_BINARIES,
    WORKSPACE_PATH,
    WRAPPER_BIN,
    plan_sandbox,
)
from tests.a04.support import BROKER_SOCKET, make_spec


def _flag_value(argv: tuple[str, ...], flag: str) -> str:
    index = argv.index(flag)
    return argv[index + 1]


def _bind_pairs(argv: tuple[str, ...], flag: str) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for index, token in enumerate(argv):
        if token == flag:
            pairs.append((argv[index + 1], argv[index + 2]))
    return tuple(pairs)


class WrapperArgumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec)
        self.argv = self.plan.argv

    def test_wrapper_binary_is_first(self) -> None:
        self.assertEqual(self.argv[0], WRAPPER_BIN)

    def test_all_required_wrapper_flags_present(self) -> None:
        for flag in (
            "--unshare-all",
            "--unshare-net",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
            "--proc",
            "--dev",
            "--chdir",
            "--seccomp",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, self.argv)

    def test_capabilities_dropped_entirely(self) -> None:
        self.assertEqual(_flag_value(self.argv, "--cap-drop"), "ALL")
        self.assertNotIn("--cap-add", self.argv)

    def test_no_privileged_escape_flags(self) -> None:
        for forbidden in ("--share-net", "--dev-bind", "--setuid", "--disable-userns"):
            with self.subTest(flag=forbidden):
                self.assertNotIn(forbidden, self.argv)

    def test_uid_and_gid_match_spec(self) -> None:
        self.assertEqual(_flag_value(self.argv, "--uid"), str(self.spec.worker_uid))
        self.assertEqual(_flag_value(self.argv, "--gid"), str(self.spec.worker_gid))

    def test_seccomp_descriptor_and_profile(self) -> None:
        self.assertEqual(_flag_value(self.argv, "--seccomp"), str(SECCOMP_FD))
        self.assertEqual(self.plan.seccomp_fd, SECCOMP_FD)
        self.assertEqual(self.plan.seccomp_profile, self.spec.seccomp_profile)

    def test_chdir_inside_scratch(self) -> None:
        self.assertEqual(_flag_value(self.argv, "--chdir"), WORKSPACE_PATH)
        self.assertTrue(WORKSPACE_PATH.startswith("/scratch/"))

    def test_scratch_size_comes_from_spec(self) -> None:
        self.assertEqual(_flag_value(self.argv, "--size"), str(self.spec.scratch_bytes))
        self.assertEqual(self.plan.scratch_bytes, self.spec.scratch_bytes)

    def test_readonly_binds_are_the_minimal_runtime(self) -> None:
        pairs = _bind_pairs(self.argv, "--ro-bind")
        self.assertEqual(tuple(source for source, _ in pairs), MINIMAL_READONLY_BINDS)
        for source, destination in pairs:
            self.assertEqual(source, destination)

    def test_only_one_writable_bind_and_it_is_the_broker_socket(self) -> None:
        writable = _bind_pairs(self.argv, "--bind")
        self.assertEqual(writable, ((BROKER_SOCKET, BROKER_SOCKET),))
        self.assertEqual(self.plan.writable_binds, ((BROKER_SOCKET, BROKER_SOCKET),))
        self.assertEqual(self.plan.broker_socket, BROKER_SOCKET)

    def test_no_forbidden_path_is_bound(self) -> None:
        for flag in ("--ro-bind", "--bind"):
            for source, _ in _bind_pairs(self.argv, flag):
                self.assertNotIn(source, FORBIDDEN_PATHS_REQUIRED)


class EnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = plan_sandbox(make_spec())

    def test_env_matches_the_safe_allowlist(self) -> None:
        self.assertEqual(self.plan.env, SAFE_ENV)
        self.assertEqual(set(self.plan.env_map), ENV_ALLOWLIST)

    def test_setenv_names_are_all_allowlisted(self) -> None:
        argv = self.plan.argv
        names = [argv[index + 1] for index, token in enumerate(argv) if token == "--setenv"]
        self.assertTrue(names)
        for name in names:
            self.assertIn(name, ENV_ALLOWLIST)

    def test_dangerous_variables_are_absent(self) -> None:
        for name in ("LD_PRELOAD", "GITHUB_TOKEN", "OPENAI_API_KEY", "HTTPS_PROXY", "SSH_AUTH_SOCK"):
            with self.subTest(name=name):
                self.assertNotIn(name, self.plan.env_map)

    def test_clearenv_precedes_setenv(self) -> None:
        argv = list(self.plan.argv)
        self.assertLess(argv.index("--clearenv"), argv.index("--setenv"))


class PayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_payload_is_appended_after_double_dash(self) -> None:
        plan = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])
        self.assertEqual(plan.payload, ("python", "-I", "adapter.py"))
        index = plan.argv.index("--")
        self.assertEqual(plan.argv[index + 1 :], ("python", "-I", "adapter.py"))
        self.assertEqual(plan.executable_argv()[-1], "adapter.py")

    def test_plan_without_payload_is_not_launchable(self) -> None:
        plan = plan_sandbox(self.spec)
        self.assertNotIn("--", plan.argv)
        with self.assertRaises(IsolationError) as caught:
            plan.executable_argv()
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_shell_payload_rejected(self) -> None:
        for binary in ("/bin/sh", "bash", "cmd.exe", "pwsh", "zsh"):
            with self.subTest(binary=binary):
                with self.assertRaises(IsolationError) as caught:
                    plan_sandbox(self.spec, [binary, "-c", "id"])
                self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_shell_binaries_catalogued(self) -> None:
        self.assertIn("bash", SHELL_BINARIES)
        self.assertIn("sh", SHELL_BINARIES)

    def test_shell_string_payload_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(self.spec, "sh -c id")  # type: ignore[arg-type]
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_empty_argument_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(self.spec, ["python", ""])
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_nul_argument_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(self.spec, ["python", "a\x00b"])
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_too_many_arguments_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(self.spec, ["python"] + ["arg"] * 80)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_non_string_element_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(self.spec, ["python", 7])  # type: ignore[list-item]
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)


class PlanIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])

    def test_plan_mirrors_spec_fields(self) -> None:
        plan, spec = self.plan, self.spec
        self.assertEqual(plan.worker_uid, spec.worker_uid)
        self.assertEqual(plan.worker_gid, spec.worker_gid)
        self.assertEqual(plan.broker_uid, spec.broker_uid)
        self.assertEqual(plan.broker_gid, spec.broker_gid)
        self.assertEqual(plan.namespaces, tuple(sorted(spec.namespaces)))
        self.assertEqual(plan.capabilities_dropped, tuple(sorted(spec.capabilities_to_drop)))
        self.assertEqual(plan.cgroup, spec.cgroup)
        self.assertEqual(plan.root_readonly, spec.root_readonly)
        self.assertEqual(plan.deny_dns, spec.allowed_egress.deny_dns)
        self.assertEqual(plan.forbidden_paths, tuple(sorted(spec.forbidden_paths)))

    def test_plan_is_frozen(self) -> None:
        with self.assertRaises(dataclasses.FrozenInstanceError):
            self.plan.argv = ()  # type: ignore[misc]

    def test_render_command_is_display_only_and_round_trips(self) -> None:
        rendered = self.plan.render_command()
        self.assertTrue(rendered.startswith("bwrap --unshare-all"))
        self.assertEqual(shlex.split(rendered), list(self.plan.argv))
        self.assertNotIn("\n", rendered)

    def test_with_payload_returns_a_new_plan(self) -> None:
        base = plan_sandbox(self.spec)
        extended = base.with_payload(["python", "-I", "adapter.py"])
        self.assertEqual(base.payload, ())
        self.assertEqual(extended.payload, ("python", "-I", "adapter.py"))
        self.assertEqual(extended.argv[: len(base.argv)], base.argv)

    def test_invalid_spec_is_refused_before_planning(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            plan_sandbox(make_spec(worker_uid=0))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_plan_requires_isolation_spec(self) -> None:
        with self.assertRaises(TypeError):
            plan_sandbox(object())  # type: ignore[arg-type]

    def test_argv_is_deterministic(self) -> None:
        again = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])
        self.assertEqual(again.argv, self.plan.argv)
        self.assertEqual(again.env, self.plan.env)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
