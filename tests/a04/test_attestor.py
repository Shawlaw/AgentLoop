"""Attestation tests: strict observations, full mount layout, limits, network."""

from __future__ import annotations

import dataclasses
import unittest

from agent_loop.isolation import (
    AttestationIncomplete,
    CapabilityState,
    IsolationError,
    IsolationReason,
    LiveAttestor,
    MountInfo,
    NamespaceState,
    NetworkState,
    ResourceState,
    SeccompState,
    UidState,
    expected_mount_layout,
    verify_environment,
)
from agent_loop.isolation import REQUIRED_NAMESPACES, NamespaceState
from tests.a04.support import BROKER_SOCKET, FakeAttestor, complete_mounts, make_spec


def _mount(spec, target: str) -> MountInfo:
    for mount in expected_mount_layout(spec):
        if mount.target == target:
            return MountInfo(
                source=mount.source, target=mount.target, fstype=mount.fstype, readonly=mount.readonly
            )
    raise AssertionError(f"target {target} not in layout")


def _replace_mount(mounts: tuple[MountInfo, ...], target: str, **changes: object) -> tuple[MountInfo, ...]:
    replaced = []
    for mount in mounts:
        if mount.target == target:
            replaced.append(dataclasses.replace(mount, **changes))
        else:
            replaced.append(mount)
    return tuple(replaced)


class CompleteEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_complete_attestor_passes(self) -> None:
        report = verify_environment(FakeAttestor(self.spec), self.spec)
        self.assertTrue(report.ok)
        self.assertEqual(report.findings, ())
        self.assertIsNone(report.blocked_reason)
        self.assertFalse(report.is_blocked)

    def test_report_reasons_helper(self) -> None:
        attestor = FakeAttestor(self.spec, uid=UidState(0, self.spec.worker_gid))
        report = verify_environment(attestor, self.spec)
        self.assertEqual(report.reasons(), (IsolationReason.UID_NOT_ISOLATED,))

    def test_stricter_resource_limits_are_accepted(self) -> None:
        attestor = FakeAttestor(self.spec)
        attestor.resources = dataclasses.replace(
            attestor.resources,
            scratch_bytes=self.spec.scratch_bytes // 2,
            memory_bytes=self.spec.cgroup.memory_bytes // 2,
        )
        self.assertTrue(verify_environment(attestor, self.spec).ok)


class IdentityAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_uid_zero_rejected(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, uid=UidState(0, 0)), self.spec)
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_wrong_uid_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, uid=UidState(self.spec.worker_uid + 1, self.spec.worker_gid)),
            self.spec,
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_wrong_gid_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, uid=UidState(self.spec.worker_uid, 0)), self.spec
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_broker_identity_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, uid=UidState(self.spec.broker_uid, self.spec.broker_gid)
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_wrong_uid_type_is_incomplete(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, uid="10001"), self.spec)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())


class NamespaceAndPrivilegeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_missing_namespace_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                namespaces=NamespaceState(pid=True, mount=True, user=True, net=False, ipc=True),
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.NAMESPACE_MISSING, report.reasons())

    def test_truthy_namespace_field_is_incomplete(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                namespaces=NamespaceState(pid=1, mount=True, user=True, net=True, ipc=True),
            ),
            self.spec,
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_effective_capability_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, capabilities=CapabilityState(effective=frozenset({"CAP_SYS_ADMIN"}), bounding=frozenset())
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.CAPABILITY_PRESENT, report.reasons())

    def test_bounding_capability_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                capabilities=CapabilityState(
                    effective=frozenset(), bounding=frozenset({"CAP_NET_ADMIN"})
                ),
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.CAPABILITY_PRESENT, report.reasons())

    def test_unrelated_bounding_capability_allowed(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                capabilities=CapabilityState(effective=frozenset(), bounding=frozenset({"CAP_NET_RAW"})),
            ),
            self.spec,
        )
        self.assertTrue(report.ok)

    def test_capability_wrong_type_is_incomplete(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, capabilities=CapabilityState(effective=frozenset({1}), bounding=frozenset())
            ),
            self.spec,
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_no_new_privs_missing_rejected(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, no_new_privs=False), self.spec)
        self.assertEqual(report.reasons(), (IsolationReason.NO_NEW_PRIVS_MISSING,))

    def test_non_bool_no_new_privs_is_incomplete(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, no_new_privs=1), self.spec)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_seccomp_disabled_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, seccomp=SeccompState(mode="disabled", profile_id="", active=False)
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.SECCOMP_MISSING, report.reasons())

    def test_seccomp_profile_mismatch_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                seccomp=SeccompState(mode="filter", profile_id="other-profile", active=True),
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.SECCOMP_MISSING, report.reasons())

    def test_seccomp_wrong_type_is_incomplete(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, seccomp=SeccompState(mode="filter", profile_id="x", active=1)
            ),
            self.spec,
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())


class MountLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()
        self.complete = FakeAttestor(self.spec).mounts

    def _report(self, mounts: tuple[MountInfo, ...]):
        return verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)

    def test_host_socket_mount_rejected(self) -> None:
        mounts = self.complete + (
            MountInfo("/var/run/docker.sock", "/var/run/docker.sock", "none", False),
        )
        self.assertIn(
            IsolationReason.HOST_SOCKET_REACHABLE, self._report(mounts).reasons()
        )

    def test_forbidden_descendant_mount_rejected(self) -> None:
        mounts = self.complete + (MountInfo("/home/alice", "/home/alice", "none", True),)
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, self._report(mounts).reasons())

    def test_forbidden_host_root_mount_rejected(self) -> None:
        mounts = self.complete + (MountInfo("/", "/hostroot", "none", True),)
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, self._report(mounts).reasons())

    def test_unexpected_writable_mount_rejected(self) -> None:
        mounts = self.complete + (MountInfo("tmpfs", "/data", "tmpfs", False),)
        self.assertIn(IsolationReason.WRITABLE_MOUNT, self._report(mounts).reasons())

    def test_unexpected_readonly_mount_rejected(self) -> None:
        mounts = self.complete + (MountInfo("/opt", "/opt", "none", True),)
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, self._report(mounts).reasons())

    def test_duplicate_target_rejected(self) -> None:
        mounts = self.complete + (_mount(self.spec, "/proc"),)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, self._report(mounts).reasons())

    def test_missing_broker_socket_mount_rejected(self) -> None:
        mounts = tuple(mount for mount in self.complete if mount.target != BROKER_SOCKET)
        report = self._report(mounts)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_wrong_broker_socket_source_rejected(self) -> None:
        mounts = _replace_mount(self.complete, BROKER_SOCKET, source="/run/agent-loop/other.sock")
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, self._report(mounts).reasons())

    def test_missing_root_mount_rejected(self) -> None:
        mounts = tuple(mount for mount in self.complete if mount.target != "/")
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, self._report(mounts).reasons())

    def test_writable_root_rejected(self) -> None:
        mounts = _replace_mount(self.complete, "/", readonly=False)
        self.assertIn(IsolationReason.ROOT_WRITABLE, self._report(mounts).reasons())


    def test_missing_devpts_child_is_incomplete(self) -> None:
        mounts = tuple(m for m in self.complete if m.target != "/dev/pts")
        report = self._report(mounts)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_writable_devpts_child_is_rejected(self) -> None:
        mounts = tuple(
            dataclasses.replace(m, readonly=False) if m.target == "/dev/pts" else m
            for m in self.complete
        )
        report = self._report(mounts)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.WRITABLE_MOUNT, report.reasons())

    def test_devpts_child_must_exist_before_attestation(self) -> None:
        self.assertTrue(any(m.target == "/dev/pts" for m in complete_mounts(self.spec)))

    def test_writable_scratch_is_expected(self) -> None:
        mounts = _replace_mount(self.complete, "/scratch", readonly=False)
        self.assertTrue(self._report(mounts).ok)

    def test_unexpected_readonly_scratch_rejected(self) -> None:
        mounts = _replace_mount(self.complete, "/scratch", readonly=True)
        self.assertIn(IsolationReason.WRITABLE_MOUNT, self._report(mounts).reasons())

    def test_non_normalised_mount_path_is_incomplete(self) -> None:
        mounts = self.complete + (MountInfo("/opt", "/opt/../etc", "none", True),)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, self._report(mounts).reasons())

    def test_complete_layout_passes(self) -> None:
        self.assertTrue(self._report(self.complete).ok)


class NetworkAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def _network(self, **overrides: object) -> NetworkState:
        values: dict[str, object] = {
            "has_netns": True,
            "routes": (),
            "dns_resolvers": (),
            "metadata_reachable": False,
            "host_loopback_reachable": False,
            "ipv6_disabled": True,
        }
        values.update(overrides)
        return NetworkState(**values)  # type: ignore[arg-type]

    def _report(self, network: NetworkState):
        return verify_environment(FakeAttestor(self.spec, network=network), self.spec)

    def test_default_route_rejected(self) -> None:
        report = self._report(self._network(routes=("default via 10.0.0.1",)))
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_non_default_route_rejected(self) -> None:
        report = self._report(self._network(routes=("10.1.2.0/24 dev eth0",)))
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_ipv6_not_disabled_rejected(self) -> None:
        report = self._report(self._network(ipv6_disabled=False))
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_missing_ipv6_evidence_is_incomplete(self) -> None:
        network = self._network()
        broken = dataclasses.replace(network, ipv6_disabled=None)  # type: ignore[arg-type]
        report = self._report(broken)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_dns_resolver_rejected(self) -> None:
        report = self._report(self._network(dns_resolvers=("10.0.0.2",)))
        self.assertIn(IsolationReason.DNS_NOT_BLOCKED, report.reasons())

    def test_metadata_reachable_rejected(self) -> None:
        report = self._report(self._network(metadata_reachable=True))
        self.assertIn(IsolationReason.METADATA_REACHABLE, report.reasons())

    def test_host_loopback_rejected(self) -> None:
        report = self._report(self._network(host_loopback_reachable=True))
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_shared_network_namespace_rejected(self) -> None:
        report = self._report(self._network(has_netns=False))
        self.assertIn(IsolationReason.NAMESPACE_MISSING, report.reasons())

    def test_malformed_routes_are_incomplete(self) -> None:
        report = self._report(self._network(routes="0.0.0.0/0"))
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())


class ResourceAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def _report(self, **overrides: object):
        return verify_environment(FakeAttestor(self.spec, **overrides), self.spec)

    def test_weaker_scratch_limit_rejected(self) -> None:
        resources = dataclasses.replace(
            FakeAttestor(self.spec).resources, scratch_bytes=self.spec.scratch_bytes + 1
        )
        report = verify_environment(FakeAttestor(self.spec, resources=resources), self.spec)
        self.assertIn(IsolationReason.RESOURCE_LIMIT_MISSING, report.reasons())

    def test_weaker_memory_limit_rejected(self) -> None:
        resources = dataclasses.replace(
            FakeAttestor(self.spec).resources, memory_bytes=self.spec.cgroup.memory_bytes + 1
        )
        report = verify_environment(FakeAttestor(self.spec, resources=resources), self.spec)
        self.assertIn(IsolationReason.RESOURCE_LIMIT_MISSING, report.reasons())

    def test_weaker_pid_and_timeout_limits_rejected(self) -> None:
        resources = dataclasses.replace(
            FakeAttestor(self.spec).resources,
            pids_max=self.spec.cgroup.pids_max + 1,
            timeout_s=self.spec.cgroup.timeout_s + 1,
        )
        report = verify_environment(FakeAttestor(self.spec, resources=resources), self.spec)
        reasons = report.reasons()
        self.assertEqual(reasons.count(IsolationReason.RESOURCE_LIMIT_MISSING), 2)

    def test_malformed_resource_observation_is_incomplete(self) -> None:
        resources = dataclasses.replace(FakeAttestor(self.spec).resources, pids_max=True)
        report = verify_environment(FakeAttestor(self.spec, resources=resources), self.spec)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_negative_resource_values_are_invalid_evidence(self) -> None:
        for field_name in (
            "scratch_bytes",
            "cpu_seconds",
            "cpu_quota_percent",
            "memory_bytes",
            "pids_max",
            "timeout_s",
        ):
            with self.subTest(field=field_name):
                resources = dataclasses.replace(
                    FakeAttestor(self.spec).resources, **{field_name: -1}
                )
                report = verify_environment(
                    FakeAttestor(self.spec, resources=resources), self.spec
                )
                self.assertFalse(report.ok)
                self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_zero_and_unlimited_resource_values_are_invalid_evidence(self) -> None:
        for value in (0, 1 << 60):
            with self.subTest(value=value):
                resources = dataclasses.replace(
                    FakeAttestor(self.spec).resources, memory_bytes=value
                )
                report = verify_environment(
                    FakeAttestor(self.spec, resources=resources), self.spec
                )
                self.assertFalse(report.ok)
                self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_stricter_valid_observations_are_accepted(self) -> None:
        resources = dataclasses.replace(
            FakeAttestor(self.spec).resources,
            scratch_bytes=self.spec.scratch_bytes // 2,
            pids_max=max(1, self.spec.cgroup.pids_max // 2),
        )
        self.assertTrue(
            verify_environment(FakeAttestor(self.spec, resources=resources), self.spec).ok
        )

    def test_missing_resource_read_is_incomplete(self) -> None:
        class _NoResourceAttestor(FakeAttestor):
            read_resource_limits = None  # type: ignore[assignment]

        report = verify_environment(_NoResourceAttestor(self.spec), self.spec)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())


class IncompleteEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_attestor_exception_blocks_with_its_reason(self) -> None:
        attestor = FakeAttestor(self.spec)
        attestor.failures["read_seccomp"] = AttestationIncomplete(
            IsolationReason.ENVIRONMENT_UNVERIFIED, "no trusted supervisor"
        )
        report = verify_environment(attestor, self.spec)
        self.assertFalse(report.ok)
        self.assertEqual(report.blocked_reason, IsolationReason.ENVIRONMENT_UNVERIFIED)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_os_error_blocks_with_attestation_incomplete(self) -> None:
        attestor = FakeAttestor(self.spec)
        attestor.failures["read_mounts"] = OSError("permission denied")
        report = verify_environment(attestor, self.spec)
        self.assertFalse(report.ok)
        self.assertEqual(report.blocked_reason, IsolationReason.ATTESTATION_INCOMPLETE)

    def test_not_implemented_blocks(self) -> None:
        attestor = FakeAttestor(self.spec)
        attestor.failures["read_capabilities"] = NotImplementedError("unsupported")
        report = verify_environment(attestor, self.spec)
        self.assertFalse(report.ok)
        self.assertTrue(report.is_blocked)

    def test_invalid_spec_raises_before_attestation(self) -> None:
        with self.assertRaises(IsolationError) as caught:
            verify_environment(FakeAttestor(make_spec()), make_spec(worker_uid=0))
        self.assertEqual(caught.exception.reason, IsolationReason.UID_NOT_ISOLATED)

    def test_verify_requires_isolation_spec(self) -> None:
        with self.assertRaises(TypeError):
            verify_environment(LiveAttestor(), object())  # type: ignore[arg-type]


class LiveAttestorTests(unittest.TestCase):
    """The live attestor must never fabricate a PASS on this host."""

    def setUp(self) -> None:
        self.spec = make_spec()

    def test_live_attestor_never_passes(self) -> None:
        report = verify_environment(LiveAttestor(), self.spec)
        self.assertFalse(report.ok)
        self.assertTrue(report.is_blocked)

    def test_live_attestor_blocks_as_environment_unverified(self) -> None:
        report = verify_environment(LiveAttestor(), self.spec)
        self.assertEqual(report.blocked_reason, IsolationReason.ENVIRONMENT_UNVERIFIED)

    def test_every_live_read_refuses(self) -> None:
        attestor = LiveAttestor()
        for method in (
            "read_uid",
            "read_namespaces",
            "read_capabilities",
            "read_no_new_privs",
            "read_seccomp",
            "read_mounts",
            "read_network_state",
            "read_resource_limits",
        ):
            with self.subTest(method=method):
                with self.assertRaises(AttestationIncomplete) as caught:
                    getattr(attestor, method)()
                self.assertEqual(caught.exception.reason, IsolationReason.ENVIRONMENT_UNVERIFIED)

    def test_live_attestor_findings_are_all_attestation_incomplete(self) -> None:
        report = verify_environment(LiveAttestor(), self.spec)
        self.assertEqual(set(report.reasons()), {IsolationReason.ATTESTATION_INCOMPLETE})
        self.assertEqual(len(report.findings), 8)




class OptionalNamespaceTests(unittest.TestCase):
    """Every namespace in the spec needs a matching typed observation."""

    def _spec(self):
        return make_spec(namespaces=REQUIRED_NAMESPACES | frozenset({"uts", "cgroup"}))

    def _state(self, **overrides: object) -> NamespaceState:
        values: dict[str, object] = {
            "pid": True,
            "mount": True,
            "user": True,
            "net": True,
            "ipc": True,
            "uts": True,
            "cgroup": True,
        }
        values.update(overrides)
        return NamespaceState(**values)  # type: ignore[arg-type]

    def test_complete_optional_namespaces_pass(self) -> None:
        spec = self._spec()
        report = verify_environment(
            FakeAttestor(spec, namespaces=self._state()), spec
        )
        self.assertTrue(report.ok)

    def test_missing_uts_observation_is_incomplete(self) -> None:
        spec = self._spec()
        report = verify_environment(
            FakeAttestor(spec, namespaces=self._state(uts=None)), spec
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_missing_cgroup_observation_is_incomplete(self) -> None:
        spec = self._spec()
        report = verify_environment(
            FakeAttestor(spec, namespaces=self._state(cgroup=None)), spec
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_shared_uts_namespace_is_rejected(self) -> None:
        spec = self._spec()
        report = verify_environment(
            FakeAttestor(spec, namespaces=self._state(uts=False)), spec
        )
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.NAMESPACE_MISSING, report.reasons())

    def test_shared_cgroup_namespace_is_rejected(self) -> None:
        spec = self._spec()
        report = verify_environment(
            FakeAttestor(spec, namespaces=self._state(cgroup=False)), spec
        )
        self.assertIn(IsolationReason.NAMESPACE_MISSING, report.reasons())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
