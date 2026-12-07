"""Environment attestation against an isolation specification (A04).

Threat boundary
---------------
Attestation is the runtime half of the isolation boundary: a specification only
describes what the launcher *should* have built, while an attestor reports what
the environment *actually* is.  ``verify_environment`` diffs the two and fails
closed on every mismatch.

Two properties matter for safety:

1. **Untrusted evidence.**  The attestor reads facts *from inside* the very
   domain being attested (``/proc``, system calls).  A compromised sandbox can
   lie about its own ``/proc``.  In-band self-report therefore cannot prove an
   isolation boundary; a protected supervisor reading host-side state is what
   would make this evidence trustworthy, and that supervisor does not exist
   here.  :class:`LiveAttestor` consequently reports
   ``ENVIRONMENT_UNVERIFIED`` instead of fabricating a PASS.
2. **No success on absence.**  A missing read, an unimplemented read or an
   unreadable environment produces ``ATTESTATION_INCOMPLETE`` findings and a
   non-ok report.  There is no "skip if unknown" path.

Authority: an ok report means "the reported environment matches the frozen
spec on this host".  It never means "a hosted runner or VM is isolated", which
is BLOCKED (see ``README.md``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .errors import IsolationError, IsolationReason
from .spec import FORBIDDEN_PATHS_REQUIRED, IsolationSpec, validate

#: Host runtime sockets that must never be visible inside a sandbox.
HOST_SOCKET_PATHS: frozenset[str] = frozenset(
    {
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/run/podman/podman.sock",
        "/run/podman/podman.sock",
        "/var/run/containerd/containerd.sock",
        "/run/containerd/containerd.sock",
        "/var/run/crio/crio.sock",
    }
)

#: Namespace names the report vocabulary understands.
_NAMESPACE_FIELDS = ("pid", "mount", "user", "net", "ipc")


# --------------------------------------------------------------------------
# Observation value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UidState:
    """Observed process identity inside the sandbox."""

    uid: int
    gid: int


@dataclass(frozen=True, slots=True)
class NamespaceState:
    """Which namespaces are unshared for the observed process."""

    pid: bool
    mount: bool
    user: bool
    net: bool
    ipc: bool

    def missing(self) -> tuple[str, ...]:
        return tuple(name for name in _NAMESPACE_FIELDS if not getattr(self, name))


@dataclass(frozen=True, slots=True)
class CapabilityState:
    """Observed effective and bounding capability sets."""

    effective: frozenset[str] = frozenset()
    bounding: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class SeccompState:
    """Observed seccomp mode, pinned profile id and enforcement flag."""

    mode: str
    profile_id: str
    active: bool


@dataclass(frozen=True, slots=True)
class MountInfo:
    """One mount visible inside the sandbox."""

    source: str
    target: str
    fstype: str = "none"
    readonly: bool = True


@dataclass(frozen=True, slots=True)
class NetworkState:
    """Observed network reachability from inside the sandbox."""

    has_netns: bool
    default_route: bool = False
    dns_resolvers: tuple[str, ...] = ()
    ipv6_default_route: bool = False
    metadata_reachable: bool = False
    host_loopback_reachable: bool = False


# --------------------------------------------------------------------------
# Attestor protocol
# --------------------------------------------------------------------------


class AttestationIncomplete(RuntimeError):
    """Raised when an attestor cannot supply trustworthy evidence."""

    def __init__(self, reason: IsolationReason, detail: str = "") -> None:
        if not isinstance(reason, IsolationReason):
            raise TypeError("reason must be an IsolationReason")
        self.reason = reason
        self.detail = detail
        super().__init__(detail or reason.value)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.reason.value}: {self.detail}" if self.detail else self.reason.value


@runtime_checkable
class EnvironmentAttestor(Protocol):
    """Source of observed facts about one sandbox environment.

    Implementations are injected by the caller so tests can supply complete or
    deliberately broken observations deterministically.  Every method may raise
    :class:`AttestationIncomplete` (or a plain ``OSError``/``NotImplementedError``,
    which is treated the same way) when it cannot produce evidence.
    """

    def read_uid(self) -> UidState: ...

    def read_namespaces(self) -> NamespaceState: ...

    def read_capabilities(self) -> CapabilityState: ...

    def read_no_new_privs(self) -> bool: ...

    def read_seccomp(self) -> SeccompState: ...

    def read_mounts(self) -> tuple[MountInfo, ...]: ...

    def read_network_state(self) -> NetworkState: ...


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finding:
    """One failed check with a stable reason code and a non-secret detail."""

    reason: IsolationReason
    detail: str


@dataclass(frozen=True, slots=True)
class IsolationReport:
    """Outcome of one attestation run.

    ``ok`` is true only when every check passed *and* no evidence was missing.
    ``blocked_reason`` is set when the environment could not be attested at all.
    """

    ok: bool
    findings: tuple[Finding, ...]
    blocked_reason: IsolationReason | None = None

    @property
    def is_blocked(self) -> bool:
        return self.blocked_reason is not None

    def reasons(self) -> tuple[IsolationReason, ...]:
        return tuple(finding.reason for finding in self.findings)


_MISSING = object()

#: Expected observation type for each attestor read.  An attestor that returns
#: something else is treated as missing evidence, never as a passing check.
_EXPECTED_TYPES: dict[str, type] = {
    "read_uid": UidState,
    "read_namespaces": NamespaceState,
    "read_capabilities": CapabilityState,
    "read_no_new_privs": bool,
    "read_seccomp": SeccompState,
    "read_mounts": tuple,
    "read_network_state": NetworkState,
}


def _matches_expected(method: str, value: object) -> bool:
    expected = _EXPECTED_TYPES[method]
    if method == "read_mounts":
        return isinstance(value, tuple) and all(isinstance(mount, MountInfo) for mount in value)
    return isinstance(value, expected)


def _call(
    attestor: EnvironmentAttestor, method: str, findings: list[Finding]
) -> tuple[object, IsolationReason | None]:
    """Run one attestor read; never let missing evidence look like success."""

    try:
        return getattr(attestor, method)(), None
    except AttestationIncomplete as exc:
        findings.append(
            Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"{method}: {exc.reason.value}")
        )
        return _MISSING, exc.reason
    except (OSError, NotImplementedError) as exc:
        findings.append(
            Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"{method}: {type(exc).__name__}")
        )
        return _MISSING, IsolationReason.ATTESTATION_INCOMPLETE


def _check_uid(state: UidState, spec: IsolationSpec, faults: list[Finding]) -> None:
    if state.uid == 0:
        faults.append(Finding(IsolationReason.UID_NOT_ISOLATED, "observed uid is 0"))
    elif state.uid != spec.worker_uid:
        faults.append(
            Finding(
                IsolationReason.UID_NOT_ISOLATED,
                f"observed uid {state.uid} is not the configured worker uid",
            )
        )
    if state.gid == 0:
        faults.append(Finding(IsolationReason.UID_NOT_ISOLATED, "observed gid is 0"))
    elif state.gid != spec.worker_gid:
        faults.append(
            Finding(
                IsolationReason.UID_NOT_ISOLATED,
                f"observed gid {state.gid} is not the configured worker gid",
            )
        )
    if state.uid == spec.broker_uid:
        faults.append(
            Finding(IsolationReason.UID_NOT_ISOLATED, "sandbox runs as the broker identity")
        )


def _check_namespaces(state: NamespaceState, faults: list[Finding]) -> None:
    for name in state.missing():
        faults.append(Finding(IsolationReason.NAMESPACE_MISSING, f"{name} namespace is shared"))


def _check_capabilities(state: CapabilityState, spec: IsolationSpec, faults: list[Finding]) -> None:
    effective = sorted(str(item) for item in state.effective)
    if effective:
        faults.append(
            Finding(IsolationReason.CAPABILITY_PRESENT, f"effective capabilities remain: {', '.join(effective)}")
        )
    leftover = sorted(
        str(item) for item in state.bounding if item in spec.capabilities_to_drop
    )
    if leftover:
        faults.append(
            Finding(IsolationReason.CAPABILITY_PRESENT, f"bounding set still holds: {', '.join(leftover)}")
        )


def _check_no_new_privs(enabled: bool, faults: list[Finding]) -> None:
    if not enabled:
        faults.append(Finding(IsolationReason.NO_NEW_PRIVS_MISSING, "no_new_privs is not set"))


def _check_seccomp(state: SeccompState, spec: IsolationSpec, faults: list[Finding]) -> None:
    if state.mode != "filter" or not state.active:
        faults.append(Finding(IsolationReason.SECCOMP_MISSING, "seccomp filter is not enforced"))
        return
    if state.profile_id != spec.seccomp_profile:
        faults.append(
            Finding(IsolationReason.SECCOMP_MISSING, "seccomp profile id does not match the spec")
        )


def _check_mounts(mounts: tuple[MountInfo, ...], spec: IsolationSpec, faults: list[Finding]) -> None:
    root_seen = False
    for mount in mounts:
        source = mount.source
        target = mount.target
        if source in HOST_SOCKET_PATHS or target in HOST_SOCKET_PATHS:
            faults.append(
                Finding(
                    IsolationReason.HOST_SOCKET_REACHABLE,
                    f"host runtime socket is mounted at {target}",
                )
            )
        if source in spec.forbidden_paths or source in FORBIDDEN_PATHS_REQUIRED:
            faults.append(
                Finding(IsolationReason.FORBIDDEN_MOUNT, f"forbidden host path {source} is mounted")
            )
        if target == "/":
            root_seen = True
            if not mount.readonly:
                faults.append(Finding(IsolationReason.ROOT_WRITABLE, "sandbox root is writable"))
    if not root_seen:
        faults.append(
            Finding(IsolationReason.ATTESTATION_INCOMPLETE, "root mount was not reported")
        )


def _check_network(state: NetworkState, spec: IsolationSpec, faults: list[Finding]) -> None:
    egress = spec.allowed_egress
    if not state.has_netns:
        faults.append(Finding(IsolationReason.NAMESPACE_MISSING, "network namespace is shared"))
    if state.default_route:
        faults.append(Finding(IsolationReason.EGRESS_NOT_BLOCKED, "a default route is present"))
    if state.dns_resolvers and egress.deny_dns:
        faults.append(Finding(IsolationReason.DNS_NOT_BLOCKED, "DNS resolvers are configured"))
    if state.ipv6_default_route and egress.deny_ipv6:
        faults.append(Finding(IsolationReason.EGRESS_NOT_BLOCKED, "an IPv6 route is present"))
    if state.metadata_reachable and egress.deny_metadata:
        faults.append(Finding(IsolationReason.METADATA_REACHABLE, "metadata service is reachable"))
    if state.host_loopback_reachable:
        faults.append(
            Finding(IsolationReason.EGRESS_NOT_BLOCKED, "host loopback services are reachable")
        )


def verify_environment(attestor: EnvironmentAttestor, spec: IsolationSpec) -> IsolationReport:
    """Compare observed environment facts against ``spec``.

    Every attestor read is attempted; a read that cannot be performed yields an
    ``ATTESTATION_INCOMPLETE`` finding and a non-ok report.  Ordering of the
    findings is deterministic.

    Raises:
        TypeError: if ``spec`` is not an :class:`IsolationSpec`.
        IsolationError: if the spec itself is invalid (the caller must fix its
            policy before attestation).
    """

    if not isinstance(spec, IsolationSpec):
        raise TypeError("spec must be an IsolationSpec")
    validate(spec)

    findings: list[Finding] = []
    blocked_reason: IsolationReason | None = None
    observations: dict[str, object] = {}
    for method in (
        "read_uid",
        "read_namespaces",
        "read_capabilities",
        "read_no_new_privs",
        "read_seccomp",
        "read_mounts",
        "read_network_state",
    ):
        value, missing_reason = _call(attestor, method, findings)
        if value is not _MISSING and not _matches_expected(method, value):
            findings.append(
                Finding(
                    IsolationReason.ATTESTATION_INCOMPLETE,
                    f"{method}: unexpected evidence type",
                )
            )
            value = _MISSING
            missing_reason = IsolationReason.ATTESTATION_INCOMPLETE
        observations[method] = value
        if missing_reason is not None and blocked_reason is None:
            blocked_reason = missing_reason

    uid = observations["read_uid"]
    namespaces = observations["read_namespaces"]
    capabilities = observations["read_capabilities"]
    no_new_privs = observations["read_no_new_privs"]
    seccomp = observations["read_seccomp"]
    mounts = observations["read_mounts"]
    network = observations["read_network_state"]

    if uid is not _MISSING:
        _check_uid(uid, spec, findings)  # type: ignore[arg-type]
    if namespaces is not _MISSING:
        _check_namespaces(namespaces, findings)  # type: ignore[arg-type]
    if capabilities is not _MISSING:
        _check_capabilities(capabilities, spec, findings)  # type: ignore[arg-type]
    if no_new_privs is not _MISSING:
        _check_no_new_privs(no_new_privs, findings)  # type: ignore[arg-type]
    if seccomp is not _MISSING:
        _check_seccomp(seccomp, spec, findings)  # type: ignore[arg-type]
    if mounts is not _MISSING:
        _check_mounts(mounts, spec, findings)  # type: ignore[arg-type]
    if network is not _MISSING:
        _check_network(network, spec, findings)  # type: ignore[arg-type]

    return IsolationReport(
        ok=not findings and blocked_reason is None,
        findings=tuple(findings),
        blocked_reason=blocked_reason,
    )


# --------------------------------------------------------------------------
# Live attestor (fail closed on this host)
# --------------------------------------------------------------------------


class LiveAttestor:
    """Attestor for the *actual* local environment; always blocked here.

    It deliberately does not trust in-band evidence.  Reading ``/proc/self`` or
    calling ``os.getuid`` from inside the domain under test proves nothing: the
    same code that would attack the sandbox can also fake its self-report.
    Trustworthy attestation requires a protected supervisor observing host-side
    state (namespaces, cgroup hierarchy, mount table, seccomp id) that candidate
    code cannot write.

    On this development host no such supervisor exists, so every method raises
    :class:`AttestationIncomplete` with ``ENVIRONMENT_UNVERIFIED`` and
    :func:`verify_environment` returns a BLOCKED report.  This is the honest
    answer; it is not a placeholder that a future caller should bypass.
    """

    def __init__(self, detail: str = "") -> None:
        self._detail = detail or (
            "in-band self-report cannot prove an isolation boundary; "
            "a protected supervisor attestor is required and is not available on this host"
        )

    def _refuse(self, label: str) -> AttestationIncomplete:
        return AttestationIncomplete(
            IsolationReason.ENVIRONMENT_UNVERIFIED, f"{label}: {self._detail}"
        )

    def read_uid(self) -> UidState:
        raise self._refuse("read_uid")

    def read_namespaces(self) -> NamespaceState:
        raise self._refuse("read_namespaces")

    def read_capabilities(self) -> CapabilityState:
        raise self._refuse("read_capabilities")

    def read_no_new_privs(self) -> bool:
        raise self._refuse("read_no_new_privs")

    def read_seccomp(self) -> SeccompState:
        raise self._refuse("read_seccomp")

    def read_mounts(self) -> tuple[MountInfo, ...]:
        raise self._refuse("read_mounts")

    def read_network_state(self) -> NetworkState:
        raise self._refuse("read_network_state")


__all__ = [
    "AttestationIncomplete",
    "CapabilityState",
    "EnvironmentAttestor",
    "Finding",
    "HOST_SOCKET_PATHS",
    "IsolationReport",
    "LiveAttestor",
    "MountInfo",
    "NamespaceState",
    "NetworkState",
    "SeccompState",
    "UidState",
    "verify_environment",
]
