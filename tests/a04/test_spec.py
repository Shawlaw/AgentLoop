"""Specification invariants: every weakened boundary must be refused."""

from __future__ import annotations

import dataclasses
import unittest

from agent_loop.isolation import (
    AllowedEgress,
    BROKER_SOCKET_PREFIX,
    CgroupLimits,
    FORBIDDEN_PATHS_REQUIRED,
    IsolationError,
    IsolationReason,
    IsolationSpec,
    MINIMAL_READONLY_BINDS,
    REQUIRED_CAPABILITIES_TO_DROP,
    REQUIRED_NAMESPACES,
    SCRATCH_TMP_PATH,
    find_faults,
    validate,
)
from tests.a04.support import BROKER_SOCKET, make_cgroup, make_egress, make_spec


class ValidSpecTests(unittest.TestCase):
    def test_valid_spec_has_no_faults(self) -> None:
        spec = make_spec()
        self.assertEqual(find_faults(spec), ())
        validate(spec)

    def test_defaults_are_the_strict_requirements(self) -> None:
        spec = make_spec()
        self.assertEqual(spec.namespaces, REQUIRED_NAMESPACES)
        self.assertEqual(spec.capabilities_to_drop, REQUIRED_CAPABILITIES_TO_DROP)
        self.assertEqual(spec.forbidden_paths, FORBIDDEN_PATHS_REQUIRED)
        self.assertTrue(spec.no_new_privs)
        self.assertTrue(spec.root_readonly)

    def test_spec_is_frozen(self) -> None:
        spec = make_spec()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            spec.worker_uid = 1  # type: ignore[misc]

    def test_validate_requires_isolation_spec(self) -> None:
        with self.assertRaises(TypeError):
            validate({"worker_uid": 10001})  # type: ignore[arg-type]
        faults = find_faults(object())  # type: ignore[arg-type]
        self.assertEqual(faults[0].reason, IsolationReason.SPEC_INVALID)


class IdentityTests(unittest.TestCase):
    def test_worker_uid_zero_rejected(self) -> None:
        spec = make_spec(worker_uid=0)
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)
        self.assertIn(
            IsolationReason.UID_NOT_ISOLATED, {fault.reason for fault in find_faults(spec)}
        )

    def test_broker_uid_zero_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(broker_uid=0))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_worker_gid_zero_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(worker_gid=0))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_shared_uid_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(worker_uid=10002, broker_uid=10002))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_shared_gid_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(worker_gid=10002, broker_gid=10002))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_boolean_uid_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(worker_uid=True))
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_out_of_range_uid_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(worker_uid=70000))
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)


class NamespaceTests(unittest.TestCase):
    def test_missing_namespace_rejected(self) -> None:
        spec = make_spec(namespaces=frozenset({"pid", "mount", "user", "ipc"}))
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.NAMESPACE_MISSING)

    def test_unknown_namespace_rejected(self) -> None:
        spec = make_spec(namespaces=REQUIRED_NAMESPACES | frozenset({"host"}))
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_namespaces_must_be_frozenset(self) -> None:
        spec = make_spec(namespaces={"pid", "mount", "user", "net", "ipc"})
        reasons = {fault.reason for fault in find_faults(spec)}
        self.assertIn(IsolationReason.SPEC_INVALID, reasons)

    def test_extra_known_namespace_is_allowed(self) -> None:
        spec = make_spec(namespaces=REQUIRED_NAMESPACES | frozenset({"uts", "cgroup"}))
        self.assertEqual(find_faults(spec), ())


class PrivilegeTests(unittest.TestCase):
    def test_no_new_privs_false_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(no_new_privs=False))
        self.assertEqual(caught.exception.reason, IsolationReason.NO_NEW_PRIVS_MISSING)

    def test_required_capability_not_dropped_rejected(self) -> None:
        spec = make_spec(
            capabilities_to_drop=REQUIRED_CAPABILITIES_TO_DROP - {"CAP_SYS_ADMIN"}
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.CAPABILITY_PRESENT)

    def test_unknown_capability_rejected(self) -> None:
        spec = make_spec(capabilities_to_drop=REQUIRED_CAPABILITIES_TO_DROP | {"CAP_MAGIC"})
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_extra_dropped_capability_allowed(self) -> None:
        spec = make_spec(capabilities_to_drop=REQUIRED_CAPABILITIES_TO_DROP | {"CAP_NET_RAW"})
        self.assertEqual(find_faults(spec), ())


class SeccompTests(unittest.TestCase):
    def test_empty_profile_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(seccomp_profile=""))
        self.assertEqual(caught.exception.reason, IsolationReason.SECCOMP_MISSING)

    def test_unconfined_profile_rejected(self) -> None:
        for profile in ("unconfined", "none", "disabled", "default"):
            with self.subTest(profile=profile):
                with self.assertRaises(IsolationError) as caught:
                    validate(make_spec(seccomp_profile=profile))
                self.assertEqual(caught.exception.reason, IsolationReason.SECCOMP_MISSING)

    def test_malformed_profile_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(seccomp_profile="A04 Minimal!"))
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)


class FilesystemAndLimitTests(unittest.TestCase):
    def test_root_writable_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(root_readonly=False))
        self.assertEqual(caught.exception.reason, IsolationReason.ROOT_WRITABLE)

    def test_scratch_zero_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(scratch_bytes=0))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_scratch_too_large_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(scratch_bytes=64 << 30))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_missing_cgroup_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(cgroup=None))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_cgroup_pids_zero_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(cgroup=make_cgroup(pids_max=0)))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_cgroup_timeout_zero_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(cgroup=make_cgroup(timeout_s=0)))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_cgroup_memory_below_floor_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(cgroup=make_cgroup(memory_bytes=1024)))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_cgroup_cpu_seconds_over_ceiling_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(cgroup=make_cgroup(cpu_seconds=10**6)))
        self.assertEqual(caught.exception.reason, IsolationReason.RESOURCE_LIMIT_MISSING)

    def test_missing_forbidden_path_rejected(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED - {"/var/run/docker.sock"}
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_invalid_forbidden_entry_rejected(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"../etc/passwd"})
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)


class EgressTests(unittest.TestCase):
    def test_dns_allowed_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(allowed_egress=make_egress(deny_dns=False)))
        self.assertEqual(caught.exception.reason, IsolationReason.DNS_NOT_BLOCKED)

    def test_metadata_allowed_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(allowed_egress=make_egress(deny_metadata=False)))
        self.assertEqual(caught.exception.reason, IsolationReason.METADATA_REACHABLE)

    def test_ipv6_allowed_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(allowed_egress=make_egress(deny_ipv6=False)))
        self.assertEqual(caught.exception.reason, IsolationReason.EGRESS_NOT_BLOCKED)

    def test_socket_outside_dedicated_prefix_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(allowed_egress=AllowedEgress(broker_socket="/tmp/agent-loop/b.sock")))
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_docker_socket_as_broker_socket_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(
                make_spec(
                    allowed_egress=AllowedEgress(
                        broker_socket="/run/agent-loop/docker.sock"
                    )
                )
            )
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_relative_broker_socket_rejected(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            validate(make_spec(allowed_egress=AllowedEgress(broker_socket="run/agent-loop/a.sock")))
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_broker_socket_colliding_with_forbidden_path_rejected(self) -> None:
        spec = make_spec(
            allowed_egress=AllowedEgress(broker_socket="/run/agent-loop/x.sock"),
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"/run/agent-loop/x.sock"}),
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)


class FaultAggregationTests(unittest.TestCase):
    def test_find_faults_reports_every_broken_invariant(self) -> None:
        spec = make_spec(
            worker_uid=0,
            no_new_privs=False,
            root_readonly=False,
            allowed_egress=make_egress(deny_dns=False),
        )
        reasons = {fault.reason for fault in find_faults(spec)}
        self.assertEqual(
            reasons,
            {
                IsolationReason.UID_NOT_ISOLATED,
                IsolationReason.NO_NEW_PRIVS_MISSING,
                IsolationReason.ROOT_WRITABLE,
                IsolationReason.DNS_NOT_BLOCKED,
            },
        )

    def test_validate_reports_the_first_fault_deterministically(self) -> None:
        spec = make_spec(worker_uid=0, no_new_privs=False)
        first = validate
        with self.assertRaises(IsolationError) as caught:
            first(spec)
        # identity is checked before privileges
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_fault_details_are_non_empty(self) -> None:
        spec = make_spec(worker_uid=0)
        fault = find_faults(spec)[0]
        self.assertTrue(fault.detail)
        self.assertNotIn("A04CANARY", fault.detail)


class MalformedFieldTests(unittest.TestCase):
    """Malformed policy fields must be refused, never raise a Python exception."""

    def test_forbidden_paths_none_is_refused_not_type_error(self) -> None:
        spec = make_spec(forbidden_paths=None)
        faults = find_faults(spec)
        self.assertIn(IsolationReason.SPEC_INVALID, {fault.reason for fault in faults})
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_forbidden_paths_list_is_refused(self) -> None:
        spec = make_spec(forbidden_paths=list(FORBIDDEN_PATHS_REQUIRED))
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)

    def test_forbidden_paths_non_string_members_refused(self) -> None:
        spec = make_spec(forbidden_paths=frozenset({1, 2}))
        faults = find_faults(spec)
        reasons = {fault.reason for fault in faults}
        self.assertIn(IsolationReason.SPEC_INVALID, reasons)
        # No exception other than the stable refusal escapes validation.
        with self.assertRaises(IsolationError):
            validate(spec)

    def test_forbidden_paths_as_string_refused(self) -> None:
        spec = make_spec(forbidden_paths="/etc/shadow")
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.SPEC_INVALID)


class PathConflictTests(unittest.TestCase):
    """Forbidden ancestors/descendants of live sandbox paths are contradictions."""

    def test_forbidden_ancestor_of_broker_socket_rejected(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"/run"})
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_forbidden_ancestor_of_scratch_rejected(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"/scratch"})
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_socket_below_forbidden_directory_rejected(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"/run/agent-loop"})
        )
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_unrelated_forbidden_entry_does_not_conflict(self) -> None:
        spec = make_spec(
            forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({"/srv/private"})
        )
        self.assertEqual(find_faults(spec), ())

    def test_host_root_entry_is_not_a_prefix_prohibition(self) -> None:
        # "/" is the required "host root bind" entry; it must not be treated as
        # an ancestor of /scratch or of the broker socket.
        spec = make_spec()
        self.assertIn("/", spec.forbidden_paths)
        self.assertEqual(find_faults(spec), ())


class LayoutConflictTests(unittest.TestCase):
    """Forbidden entries are validated against the complete planned layout."""

    def _assert_conflict(self, entry: str) -> None:
        spec = make_spec(forbidden_paths=FORBIDDEN_PATHS_REQUIRED | frozenset({entry}))
        with self.assertRaises(IsolationError) as caught:
            validate(spec)
        self.assertEqual(caught.exception.reason, IsolationReason.FORBIDDEN_MOUNT)

    def test_forbidding_a_mandatory_readonly_bind_is_refused(self) -> None:
        for source in MINIMAL_READONLY_BINDS:
            with self.subTest(source=source):
                self._assert_conflict(source)

    def test_forbidding_a_descendant_of_a_mandatory_bind_is_refused(self) -> None:
        self._assert_conflict("/usr/lib")
        self._assert_conflict("/workspace/src")

    def test_forbidding_the_socket_exactly_is_refused(self) -> None:
        self._assert_conflict(BROKER_SOCKET)

    def test_forbidding_a_descendant_of_scratch_is_refused(self) -> None:
        self._assert_conflict("/scratch/work")

    def test_forbidding_a_descendant_of_the_scratch_tmp_is_refused(self) -> None:
        self._assert_conflict(SCRATCH_TMP_PATH + "/x")

    def test_forbidding_an_ancestor_of_a_bind_is_refused(self) -> None:
        self._assert_conflict("/usr/local")

    def test_required_host_namespace_entries_do_not_conflict(self) -> None:
        spec = make_spec()
        self.assertEqual(find_faults(spec), ())

    def test_root_sentinel_keeps_exact_match_meaning(self) -> None:
        # "/" only means "host root bind"; it is not a prefix prohibition.
        self.assertEqual(find_faults(make_spec()), ())
        self.assertIn("/", make_spec().forbidden_paths)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
