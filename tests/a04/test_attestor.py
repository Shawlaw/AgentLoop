"""Attestation tests: every observed deviation is reported with its reason."""

from __future__ import annotations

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
    SeccompState,
    UidState,
    verify_environment,
)
from tests.a04.support import BROKER_SOCKET, FakeAttestor, make_spec


class CompleteEnvironmentTests(unittest.TestCase):
    def test_complete_attestor_passes(self) -> None:
        spec = make_spec()
        report = verify_environment(FakeAttestor(spec), spec)
        self.assertTrue(report.ok)
        self.assertEqual(report.findings, ())
        self.assertIsNone(report.blocked_reason)
        self.assertFalse(report.is_blocked)

    def test_report_reasons_helper(self) -> None:
        spec = make_spec()
        attestor = FakeAttestor(spec, uid=UidState(0, spec.worker_gid))
        report = verify_environment(attestor, spec)
        self.assertEqual(report.reasons(), (IsolationReason.UID_NOT_ISOLATED,))
        self.assertFalse(report.ok)


class IdentityAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_uid_zero_rejected(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, uid=UidState(0, 0)), self.spec)
        reasons = {finding.reason for finding in report.findings}
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, reasons)
        self.assertFalse(report.ok)

    def test_wrong_uid_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, uid=UidState(self.spec.worker_uid + 1, self.spec.worker_gid)),
            self.spec,
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_wrong_gid_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, uid=UidState(self.spec.worker_uid, 0)),
            self.spec,
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())

    def test_sandbox_running_as_broker_identity_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, uid=UidState(self.spec.broker_uid, self.spec.broker_gid)
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.UID_NOT_ISOLATED, report.reasons())


class NamespaceAndPrivilegeAttestationTests(unittest.TestCase):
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

    def test_effective_capability_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                capabilities=CapabilityState(effective=frozenset({"CAP_SYS_ADMIN"})),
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
                capabilities=CapabilityState(
                    effective=frozenset(), bounding=frozenset({"CAP_NET_RAW"})
                ),
            ),
            self.spec,
        )
        self.assertTrue(report.ok)

    def test_no_new_privs_missing_rejected(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, no_new_privs=False), self.spec)
        self.assertEqual(report.reasons(), (IsolationReason.NO_NEW_PRIVS_MISSING,))

    def test_seccomp_disabled_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                seccomp=SeccompState(mode="disabled", profile_id="", active=False),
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


class MountAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_host_socket_mount_rejected(self) -> None:
        mounts = FakeAttestor(self.spec).mounts + (
            MountInfo(source="/var/run/docker.sock", target="/var/run/docker.sock"),
        )
        report = verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)
        self.assertIn(IsolationReason.HOST_SOCKET_REACHABLE, report.reasons())

    def test_forbidden_mount_source_rejected(self) -> None:
        mounts = FakeAttestor(self.spec).mounts + (
            MountInfo(source="/home", target="/home", readonly=True),
        )
        report = verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, report.reasons())

    def test_host_root_mount_rejected(self) -> None:
        mounts = FakeAttestor(self.spec).mounts + (
            MountInfo(source="/", target="/hotel", readonly=True),
        )
        report = verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)
        self.assertIn(IsolationReason.FORBIDDEN_MOUNT, report.reasons())

    def test_writable_root_rejected(self) -> None:
        mounts = (
            MountInfo(source="tmpfs", target="/", fstype="tmpfs", readonly=False),
        ) + tuple(mount for mount in FakeAttestor(self.spec).mounts if mount.target != "/")
        report = verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)
        self.assertIn(IsolationReason.ROOT_WRITABLE, report.reasons())

    def test_missing_root_mount_is_incomplete(self) -> None:
        mounts = tuple(mount for mount in FakeAttestor(self.spec).mounts if mount.target != "/")
        report = verify_environment(FakeAttestor(self.spec, mounts=mounts), self.spec)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())
        self.assertFalse(report.ok)

    def test_broker_socket_mount_is_expected(self) -> None:
        report = verify_environment(FakeAttestor(self.spec), self.spec)
        mounted = {mount.source for mount in FakeAttestor(self.spec).mounts}
        self.assertIn(BROKER_SOCKET, mounted)
        self.assertTrue(report.ok)


class NetworkAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_default_route_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, network=NetworkState(has_netns=True, default_route=True)),
            self.spec,
        )
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_dns_resolver_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec,
                network=NetworkState(has_netns=True, dns_resolvers=("10.0.0.2",)),
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.DNS_NOT_BLOCKED, report.reasons())

    def test_metadata_reachable_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, network=NetworkState(has_netns=True, metadata_reachable=True)),
            self.spec,
        )
        self.assertIn(IsolationReason.METADATA_REACHABLE, report.reasons())

    def test_ipv6_route_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, network=NetworkState(has_netns=True, ipv6_default_route=True)),
            self.spec,
        )
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_host_loopback_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(
                self.spec, network=NetworkState(has_netns=True, host_loopback_reachable=True)
            ),
            self.spec,
        )
        self.assertIn(IsolationReason.EGRESS_NOT_BLOCKED, report.reasons())

    def test_shared_network_namespace_rejected(self) -> None:
        report = verify_environment(
            FakeAttestor(self.spec, network=NetworkState(has_netns=False)), self.spec
        )
        self.assertIn(IsolationReason.NAMESPACE_MISSING, report.reasons())


class IncompleteEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = make_spec()

    def test_attestor_exception_blocks_with_attestation_incomplete(self) -> None:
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

    def test_unexpected_evidence_type_is_incomplete(self) -> None:
        attestor = FakeAttestor(self.spec, uid={"uid": self.spec.worker_uid})
        report = verify_environment(attestor, self.spec)
        self.assertFalse(report.ok)
        self.assertEqual(report.blocked_reason, IsolationReason.ATTESTATION_INCOMPLETE)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

    def test_mounts_of_wrong_type_are_incomplete(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, mounts=("/usr",)), self.spec)
        self.assertFalse(report.ok)
        self.assertEqual(report.blocked_reason, IsolationReason.ATTESTATION_INCOMPLETE)

    def test_non_bool_no_new_privs_is_incomplete(self) -> None:
        report = verify_environment(FakeAttestor(self.spec, no_new_privs=1), self.spec)
        self.assertFalse(report.ok)
        self.assertIn(IsolationReason.ATTESTATION_INCOMPLETE, report.reasons())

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
        ):
            with self.subTest(method=method):
                with self.assertRaises(AttestationIncomplete) as caught:
                    getattr(attestor, method)()
                self.assertEqual(caught.exception.reason, IsolationReason.ENVIRONMENT_UNVERIFIED)

    def test_live_attestor_findings_are_all_attestation_incomplete(self) -> None:
        report = verify_environment(LiveAttestor(), self.spec)
        self.assertEqual(
            set(report.reasons()), {IsolationReason.ATTESTATION_INCOMPLETE}
        )
        self.assertEqual(len(report.findings), 7)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
