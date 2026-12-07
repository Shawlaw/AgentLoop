"""Planner tests: argv, mount layout, environment and launcher obligations."""

from __future__ import annotations

import dataclasses
import shlex
import unittest

from agent_loop.isolation import (
    ENV_ALLOWLIST,
    ExpectedMount,
    FORBIDDEN_PATHS_REQUIRED,
    IsolationError,
    IsolationReason,
    MINIMAL_READONLY_BINDS,
    ROOT_PATH,
    SAFE_ENV,
    SCRATCH_TMP_PATH,
    SECCOMP_FD,
    SHELL_BINARIES,
    WORKSPACE_PATH,
    WRAPPER_BIN,
    expected_mount_layout,
    mount_layout_for,
    plan_sandbox,
)
from tests.a04.support import BROKER_SOCKET, make_spec


def _flag_value(argv: tuple[str, ...], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def _pairs(argv: tuple[str, ...], flag: str) -> tuple[tuple[str, str], ...]:
    return tuple((argv[index + 1], argv[index + 2]) for index, token in enumerate(argv) if token == flag)


def _argv_mount_layout(argv: tuple[str, ...]) -> tuple[ExpectedMount, ...]:
    """Independently reconstruct the mount layout from actual argv options.

    Read-only is derived from the explicit ``--remount-ro <target>`` options, not
    assumed from the mount flag, so a plan that forgets to remount ``/proc`` or
    ``/dev`` no longer compares equal to the expected layout.
    """

    remounted: set[str] = {
        argv[index + 1]
        for index, token in enumerate(argv)
        if token == "--remount-ro" and index + 1 < len(argv)
    }
    layout: list[ExpectedMount] = []

    def record(source: str, target: str, fstype: str, *, force_ro: bool = False) -> None:
        layout.append(
            ExpectedMount(
                source=source,
                target=target,
                readonly=force_ro or target in remounted,
                fstype=fstype,
            )
        )

    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--tmpfs":
            record("tmpfs", argv[index + 1], "tmpfs")
            index += 2
            continue
        if token == "--ro-bind":
            record(argv[index + 1], argv[index + 2], "none", force_ro=True)
            index += 3
            continue
        if token == "--bind":
            record(argv[index + 1], argv[index + 2], "none")
            index += 3
            continue
        if token in {"--proc", "--dev"}:
            record(
                "proc" if token == "--proc" else "tmpfs",
                argv[index + 1],
                "proc" if token == "--proc" else "tmpfs",
            )
            if token == "--dev":
                # bubblewrap's --dev establishes a devpts child mount as well;
                # the read-only requirement is remounted explicitly.
                record("devpts", "/dev/pts", "devpts")
            index += 2
            continue
        index += 1
    return tuple(layout)


class WrapperArgumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec)
        self.argv = self.plan.argv

    def test_wrapper_binary_is_first(self) -> None:
        self.assertEqual(self.argv[0], WRAPPER_BIN)

    def test_cgroup_namespace_is_mandatory_only_when_declared(self) -> None:
        spec = make_spec()
        optional = plan_sandbox(spec).argv
        required = plan_sandbox(dataclasses.replace(spec, namespaces=spec.namespaces | {"cgroup"})).argv
        self.assertIn("--unshare-all", optional)
        self.assertNotIn("--unshare-cgroup", optional)
        self.assertEqual(required.count("--unshare-cgroup"), 1)
        self.assertLess(required.index("--unshare-all"), required.index("--unshare-cgroup"))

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
            "--tmpfs",
            "--remount-ro",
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

    def test_root_and_child_mounts_are_remounted_read_only(self) -> None:
        tmpfs_targets = [self.argv[index + 1] for index, token in enumerate(self.argv) if token == "--tmpfs"]
        self.assertEqual(tmpfs_targets[0], ROOT_PATH)
        remounted = {
            self.argv[index + 1]
            for index, token in enumerate(self.argv)
            if token == "--remount-ro"
        }
        self.assertEqual(remounted, {ROOT_PATH, "/proc", "/dev", "/dev/pts"})
        remount_at = self.argv.index("--remount-ro")
        for mount_flag in ("--ro-bind", "--bind", "--proc", "--dev"):
            if mount_flag in self.argv:
                self.assertLess(self.argv.index(mount_flag), remount_at)

    def test_no_unbounded_tmp_mount(self) -> None:
        tmpfs_targets = [self.argv[index + 1] for index, token in enumerate(self.argv) if token == "--tmpfs"]
        self.assertNotIn("/tmp", tmpfs_targets)
        self.assertTrue(all(target.startswith("/scratch") for target in tmpfs_targets if target != ROOT_PATH))
        self.assertEqual(self.plan.env_map["TMPDIR"], SCRATCH_TMP_PATH)
        self.assertTrue(SCRATCH_TMP_PATH.startswith(self.plan.scratch_path))

    def test_exactly_one_size_budget(self) -> None:
        self.assertEqual(self.argv.count("--size"), 1)
        size_index = self.argv.index("--size")
        self.assertEqual(self.argv[size_index + 1], str(self.spec.scratch_bytes))
        self.assertEqual(self.argv[size_index + 2], "--tmpfs")
        self.assertEqual(self.argv[size_index + 3], self.plan.scratch_path)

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

    def test_readonly_binds_are_the_minimal_runtime(self) -> None:
        pairs = _pairs(self.argv, "--ro-bind")
        self.assertEqual(tuple(source for source, _ in pairs), MINIMAL_READONLY_BINDS)
        for source, destination in pairs:
            self.assertEqual(source, destination)

    def test_only_one_writable_bind_and_it_is_the_broker_socket(self) -> None:
        self.assertEqual(_pairs(self.argv, "--bind"), ((BROKER_SOCKET, BROKER_SOCKET),))
        self.assertEqual(self.plan.writable_binds, ((BROKER_SOCKET, BROKER_SOCKET),))
        self.assertEqual(self.plan.broker_socket, BROKER_SOCKET)

    def test_no_forbidden_path_is_bound(self) -> None:
        for flag in ("--ro-bind", "--bind"):
            for source, _ in _pairs(self.argv, flag):
                self.assertNotIn(source, FORBIDDEN_PATHS_REQUIRED)


class MountLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec)

    def test_plan_layout_matches_the_shared_contract(self) -> None:
        self.assertEqual(self.plan.mount_layout, expected_mount_layout(self.spec))

    def test_argv_encodes_the_same_layout(self) -> None:
        self.assertEqual(_argv_mount_layout(self.plan.argv), self.plan.mount_layout)

    def test_layout_covers_the_expected_targets(self) -> None:
        targets = {mount.target for mount in self.plan.mount_layout}
        self.assertEqual(
            targets,
            {
                ROOT_PATH,
                *MINIMAL_READONLY_BINDS,
                "/scratch",
                BROKER_SOCKET,
                "/proc",
                "/dev",
                "/dev/pts",
            },
        )

    def test_root_and_runtime_are_read_only(self) -> None:
        for mount in self.plan.mount_layout:
            if mount.target in {ROOT_PATH, *MINIMAL_READONLY_BINDS, "/proc", "/dev"}:
                self.assertTrue(mount.readonly, mount.target)

    def test_only_scratch_and_socket_are_writable(self) -> None:
        writable = {mount.target for mount in self.plan.mount_layout if not mount.readonly}
        self.assertEqual(writable, {"/scratch", BROKER_SOCKET})

    def test_child_mount_remounts_are_encoded_in_argv(self) -> None:
        remount_flags = [
            self.plan.argv[index + 1]
            for index, token in enumerate(self.plan.argv)
            if token == "--remount-ro"
        ]
        self.assertEqual(remount_flags, ["/proc", "/dev", "/dev/pts", ROOT_PATH])

    def test_missing_child_remount_breaks_the_derived_layout(self) -> None:
        argv = list(self.plan.argv)
        index = argv.index("--remount-ro")
        del argv[index : index + 4]  # drop "--remount-ro /proc --remount-ro /dev"
        mutated = dataclasses.replace(self.plan, argv=tuple(argv))
        derived = _argv_mount_layout(mutated.argv)
        self.assertNotEqual(derived, self.plan.mount_layout)
        readonly_by_target = {mount.target: mount.readonly for mount in derived}
        self.assertFalse(readonly_by_target["/proc"])
        self.assertFalse(readonly_by_target["/dev"])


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

    def test_home_and_tmpdir_live_in_bounded_scratch(self) -> None:
        for name in ("HOME", "TMPDIR"):
            with self.subTest(name=name):
                self.assertTrue(self.plan.env_map[name].startswith("/scratch"))

    def test_clearenv_precedes_setenv(self) -> None:
        argv = list(self.plan.argv)
        self.assertLess(argv.index("--clearenv"), argv.index("--setenv"))


class LauncherObligationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.plan = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])

    def test_obligations_cover_every_non_argv_limit(self) -> None:
        self.assertEqual(
            self.plan.obligation_names,
            {
                "privilege",
                "cgroup",
                "timeout",
                "root",
                "scratch",
                "mounts",
                "network",
                "broker_socket",
            },
        )

    def test_network_obligation_declares_ipv6_dns_metadata_denial(self) -> None:
        network = {
            obligation.name: dict(obligation.requirements) for obligation in self.plan.obligations
        }["network"]
        self.assertEqual(network["deny_ipv6"], "true")
        self.assertEqual(network["deny_dns"], "true")
        self.assertEqual(network["deny_metadata"], "true")
        self.assertEqual(network["no_default_route"], "true")

    def test_mounts_obligation_declares_child_remounts(self) -> None:
        mounts = {
            obligation.name: dict(obligation.requirements) for obligation in self.plan.obligations
        }["mounts"]
        for key in ("root_remount_ro", "proc_remount_ro", "dev_remount_ro"):
            self.assertEqual(mounts[key], "true")
        self.assertIn("proc->/proc:ro", mounts["layout"])
        self.assertIn("devpts->/dev/pts:ro", mounts["layout"])
        self.assertEqual(mounts["dev_pts_remount_ro"], "true")

    def test_cgroup_obligation_matches_the_spec(self) -> None:
        cgroup = {obligation.name: dict(obligation.requirements) for obligation in self.plan.obligations}["cgroup"]
        self.assertEqual(cgroup["cpu_seconds"], str(self.spec.cgroup.cpu_seconds))
        self.assertEqual(cgroup["memory_bytes"], str(self.spec.cgroup.memory_bytes))
        self.assertEqual(cgroup["pids_max"], str(self.spec.cgroup.pids_max))

    def test_timeout_obligation_requires_a_kill_at_deadline(self) -> None:
        timeout = {obligation.name: dict(obligation.requirements) for obligation in self.plan.obligations}["timeout"]
        self.assertEqual(timeout["timeout_s"], str(self.spec.cgroup.timeout_s))
        self.assertEqual(timeout["kill_at_deadline"], "true")

    def test_privilege_obligation_records_identity_and_seccomp(self) -> None:
        privilege = {obligation.name: dict(obligation.requirements) for obligation in self.plan.obligations}["privilege"]
        self.assertEqual(privilege["no_new_privs"], "enabled")
        self.assertEqual(privilege["capabilities"], "ALL dropped")
        self.assertEqual(privilege["seccomp_profile"], self.spec.seccomp_profile)
        self.assertEqual(privilege["worker_uid"], str(self.spec.worker_uid))

    def test_executable_argv_requires_acknowledged_obligations(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            self.plan.executable_argv()
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)
        with self.assertRaises(IsolationError) as caught:
            self.plan.executable_argv(acknowledged_obligations=frozenset({"privilege"}))
        self.assertIn("cgroup", str(caught.exception))

    def test_executable_argv_after_acknowledgement(self) -> None:
        argv = self.plan.executable_argv(acknowledged_obligations=self.plan.obligation_names)
        self.assertEqual(argv, self.plan.argv)
        self.assertEqual(argv[-1], "adapter.py")

    def test_render_obligations_is_display_only(self) -> None:
        lines = self.plan.render_obligations()
        self.assertEqual(len(lines), len(self.plan.obligations))
        self.assertTrue(any(line.startswith("timeout:") for line in lines))


class PayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_payload_is_appended_after_double_dash(self) -> None:
        plan = plan_sandbox(self.spec, ["python", "-I", "adapter.py"])
        self.assertEqual(plan.payload, ("python", "-I", "adapter.py"))
        index = plan.argv.index("--")
        self.assertEqual(plan.argv[index + 1 :], ("python", "-I", "adapter.py"))

    def test_plan_without_payload_is_not_launchable(self) -> None:
        plan = plan_sandbox(self.spec)
        self.assertNotIn("--", plan.argv)
        with self.assertRaises(IsolationError) as caught:
            plan.executable_argv(acknowledged_obligations=plan.obligation_names)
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
        self.assertEqual(again.mount_layout, self.plan.mount_layout)




class DevChildLayoutTests(unittest.TestCase):
    """The /dev child layout is asserted from the shared layout, not the plan."""

    def test_shared_layout_declares_dev_and_devpts(self) -> None:
        by_target = {mount.target: mount for mount in mount_layout_for(BROKER_SOCKET)}
        self.assertEqual(
            by_target["/dev"],
            ExpectedMount(source="tmpfs", target="/dev", readonly=True, fstype="tmpfs"),
        )
        self.assertEqual(
            by_target["/dev/pts"],
            ExpectedMount(source="devpts", target="/dev/pts", readonly=True, fstype="devpts"),
        )

    def test_plan_keeps_only_scratch_and_socket_writable(self) -> None:
        plan = plan_sandbox(make_spec())
        writable = {mount.target for mount in plan.mount_layout if not mount.readonly}
        self.assertEqual(writable, {"/scratch", BROKER_SOCKET})

    def test_dev_children_are_remounted_after_mounting(self) -> None:
        plan = plan_sandbox(make_spec())
        argv = plan.argv
        self.assertLess(argv.index("--dev"), argv.index("--remount-ro"))
        remounts = [
            argv[index + 1]
            for index, token in enumerate(argv)
            if token == "--remount-ro"
        ]
        self.assertIn("/dev", remounts)
        self.assertIn("/dev/pts", remounts)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
