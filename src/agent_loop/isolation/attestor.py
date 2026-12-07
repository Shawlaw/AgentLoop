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
2. **No success on absence.**  Every observation is strictly typed and every
   checked invariant needs explicit evidence.  A missing read, an unimplemented
   read, a malformed field or an unreadable environment produces
   ``ATTESTATION_INCOMPLETE`` findings and a non-ok report.  There is no
   "skip if unknown" and no safe default for an omitted field.

The checks cover identity, namespaces, capabilities, ``no_new_privs``, seccomp,
the **complete mount layout** derived from the same spec (sources and targets
normalised, forbidden *descendants*, unexpected writable mounts, duplicate or
missing targets, broker socket identity), the **kernel resource limits** the
launcher is obliged to set, and network reachability including non-default
routes.

Authority: an ok report means "the reported environment matches the frozen
spec on this host".  It never means "a hosted runner or VM is isolated", which
is BLOCKED (see ``README.md``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .errors import IsolationError, IsolationReason
from .planner import ExpectedMount, expected_mount_layout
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

_REQUIRED_NAMESPACE_FIELDS = ("pid", "mount", "user", "net", "ipc")
_NAMESPACE_FIELDS = _REQUIRED_NAMESPACE_FIELDS + ("uts", "cgroup")

_PSEUDO_SOURCES: frozenset[str] = frozenset({"tmpfs", "proc", "devtmpfs", "devpts", "none"})

_PRINTABLE_ASCII: frozenset[str] = frozenset(chr(code) for code in range(0x20, 0x7F))


# --------------------------------------------------------------------------
# Observation value objects (no defaults: an omitted field is not "safe")
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UidState:
    """Observed process identity inside the sandbox."""

    uid: int
    gid: int


@dataclass(frozen=True, slots=True)
class NamespaceState:
    """Which namespaces are unshared for the observed process.

    The five required namespaces are mandatory observations.  ``uts`` and
    ``cgroup`` are optional in a spec; when the spec requires them the observed
    value must be present (a missing observation is ``ATTESTATION_INCOMPLETE``),
    never silently skipped.
    """

    pid: bool
    mount: bool
    user: bool
    net: bool
    ipc: bool
    uts: bool | None = None
    cgroup: bool | None = None

    def missing(self) -> tuple[str, ...]:
        return tuple(
            name
            for name in _REQUIRED_NAMESPACE_FIELDS
            if getattr(self, name) is not True
        )


@dataclass(frozen=True, slots=True)
class CapabilityState:
    """Observed effective and bounding capability sets."""

    effective: frozenset[str]
    bounding: frozenset[str]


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
    fstype: str
    readonly: bool


@dataclass(frozen=True, slots=True)
class NetworkState:
    """Observed network reachability from inside the sandbox."""

    has_netns: bool
    routes: tuple[str, ...]
    dns_resolvers: tuple[str, ...]
    metadata_reachable: bool
    host_loopback_reachable: bool
    ipv6_disabled: bool


@dataclass(frozen=True, slots=True)
class ResourceState:
    """Observed kernel limits; the launcher obligation made observable."""

    scratch_bytes: int
    cpu_seconds: int
    cpu_quota_percent: int
    memory_bytes: int
    pids_max: int
    timeout_s: int


#: Lower/upper bounds for a meaningful resource observation.  ``0`` is the
#: "unlimited" sentinel in most cgroup interfaces and is therefore rejected, as
#: are negative or absurdly large values.
RESOURCE_OBSERVATION_MIN = 1
RESOURCE_OBSERVATION_MAX = 1 << 50

MAX_ROUTE_ENTRIES = 32
MAX_ROUTE_CHARS = 128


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

    def read_resource_limits(self) -> ResourceState: ...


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

#: Read ordering; also the order findings are reported in.
_READ_ORDER = (
    "read_uid",
    "read_namespaces",
    "read_capabilities",
    "read_no_new_privs",
    "read_seccomp",
    "read_mounts",
    "read_network_state",
    "read_resource_limits",
)


# --------------------------------------------------------------------------
# Observation validation
# --------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_str_tuple(value: object) -> bool:
    return isinstance(value, tuple) and all(isinstance(item, str) for item in value)


def _is_str_frozenset(value: object) -> bool:
    return isinstance(value, frozenset) and all(isinstance(item, str) for item in value)


def _observation_fault(method: str, value: object) -> str | None:
    """Return a detail when an observation is malformed, else None.

    Nested fields are type-checked explicitly: a truthy integer must not stand in
    for a boolean namespace flag, and an empty capability set is only meaningful
    when it really is a frozenset of strings.
    """

    if method == "read_uid":
        if not isinstance(value, UidState) or not _is_int(value.uid) or not _is_int(value.gid):
            return "uid observation is malformed"
        return None
    if method == "read_namespaces":
        if not isinstance(value, NamespaceState):
            return "namespace observation is malformed"
        for name in _REQUIRED_NAMESPACE_FIELDS:
            if not isinstance(getattr(value, name), bool):
                return f"namespace field {name} is not a boolean"
        for name in ("uts", "cgroup"):
            observed = getattr(value, name, None)
            if observed is not None and not isinstance(observed, bool):
                return f"namespace field {name} is not a boolean or None"
        return None
    if method == "read_capabilities":
        if not isinstance(value, CapabilityState):
            return "capability observation is malformed"
        if not _is_str_frozenset(value.effective) or not _is_str_frozenset(value.bounding):
            return "capability sets are not frozensets of strings"
        return None
    if method == "read_no_new_privs":
        return None if isinstance(value, bool) else "no_new_privs observation is not a boolean"
    if method == "read_seccomp":
        if not isinstance(value, SeccompState):
            return "seccomp observation is malformed"
        if not isinstance(value.mode, str) or not isinstance(value.profile_id, str):
            return "seccomp fields are not strings"
        if not isinstance(value.active, bool):
            return "seccomp active flag is not a boolean"
        return None
    if method == "read_mounts":
        if not isinstance(value, tuple) or not all(isinstance(mount, MountInfo) for mount in value):
            return "mount observations are malformed"
        for mount in value:
            if (
                not isinstance(mount.source, str)
                or not isinstance(mount.target, str)
                or not isinstance(mount.fstype, str)
                or not isinstance(mount.readonly, bool)
            ):
                return "mount fields are malformed"
        return None
    if method == "read_network_state":
        if not isinstance(value, NetworkState):
            return "network observation is malformed"
        if not isinstance(value.has_netns, bool):
            return "has_netns is not a boolean"
        if not _is_str_tuple(value.routes) or not _is_str_tuple(value.dns_resolvers):
            return "network route/resolver fields are malformed"
        for label, entries in (("routes", value.routes), ("dns_resolvers", value.dns_resolvers)):
            if len(entries) > MAX_ROUTE_ENTRIES:
                return f"{label} has too many entries"
            for entry in entries:
                if not entry or len(entry) > MAX_ROUTE_CHARS:
                    return f"{label} entry is malformed"
                if any(character not in _PRINTABLE_ASCII for character in entry):
                    return f"{label} entry is not printable ASCII"
        if not isinstance(value.metadata_reachable, bool) or not isinstance(
            value.host_loopback_reachable, bool
        ):
            return "network reachability flags are not booleans"
        if not isinstance(value.ipv6_disabled, bool):
            return "ipv6_disabled is not a boolean"
        return None
    if method == "read_resource_limits":
        if not isinstance(value, ResourceState):
            return "resource observation is malformed"
        for field_name in (
            "scratch_bytes",
            "cpu_seconds",
            "cpu_quota_percent",
            "memory_bytes",
            "pids_max",
            "timeout_s",
        ):
            observed = getattr(value, field_name)
            if not _is_int(observed):
                return f"resource field {field_name} is not an int"
            if not RESOURCE_OBSERVATION_MIN <= observed <= RESOURCE_OBSERVATION_MAX:
                return f"resource field {field_name} is outside its valid domain"
        return None
    return "unknown observation"  # pragma: no cover - read order is fixed


def _call(
    attestor: EnvironmentAttestor, method: str, findings: list[Finding]
) -> tuple[object, IsolationReason | None]:
    """Run one attestor read; never let missing evidence look like success."""

    try:
        value = getattr(attestor, method)()
    except AttestationIncomplete as exc:
        findings.append(
            Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"{method}: {exc.reason.value}")
        )
        return _MISSING, exc.reason
    except (OSError, NotImplementedError, AttributeError, TypeError) as exc:
        # A missing/uncallable read is missing evidence: fail closed instead of
        # letting an attestor implementation bug surface as a crash.
        findings.append(
            Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"{method}: {type(exc).__name__}")
        )
        return _MISSING, IsolationReason.ATTESTATION_INCOMPLETE
    fault = _observation_fault(method, value)
    if fault is not None:
        findings.append(Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"{method}: {fault}"))
        return _MISSING, IsolationReason.ATTESTATION_INCOMPLETE
    return value, None


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------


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
    if state.uid == spec.broker_uid or state.gid == spec.broker_gid:
        faults.append(
            Finding(IsolationReason.UID_NOT_ISOLATED, "sandbox runs as the broker identity")
        )


def _check_namespaces(
    state: NamespaceState, spec: IsolationSpec, faults: list[Finding]
) -> None:
    required = state.missing()
    for name in required:
        faults.append(Finding(IsolationReason.NAMESPACE_MISSING, f"{name} namespace is shared"))
    for name in sorted(spec.namespaces):
        observed = getattr(state, name, None)
        if observed is None:
            faults.append(
                Finding(
                    IsolationReason.ATTESTATION_INCOMPLETE,
                    f"{name} namespace observation is missing",
                )
            )
        elif observed is not True:
            faults.append(
                Finding(
                    IsolationReason.NAMESPACE_MISSING,
                    f"{name} namespace is shared",
                )
            )


def _check_capabilities(state: CapabilityState, spec: IsolationSpec, faults: list[Finding]) -> None:
    if state.effective:
        faults.append(
            Finding(
                IsolationReason.CAPABILITY_PRESENT,
                "effective capabilities remain: " + ", ".join(sorted(state.effective)),
            )
        )
    leftover = sorted(state.bounding & spec.capabilities_to_drop)
    if leftover:
        faults.append(
            Finding(
                IsolationReason.CAPABILITY_PRESENT,
                "bounding set still holds: " + ", ".join(leftover),
            )
        )


def _check_no_new_privs(enabled: bool, faults: list[Finding]) -> None:
    if enabled is not True:
        faults.append(Finding(IsolationReason.NO_NEW_PRIVS_MISSING, "no_new_privs is not set"))


def _check_seccomp(state: SeccompState, spec: IsolationSpec, faults: list[Finding]) -> None:
    if state.mode != "filter" or state.active is not True:
        faults.append(Finding(IsolationReason.SECCOMP_MISSING, "seccomp filter is not enforced"))
        return
    if state.profile_id != spec.seccomp_profile:
        faults.append(
            Finding(IsolationReason.SECCOMP_MISSING, "seccomp profile id does not match the spec")
        )


def _normalise_mount_path(value: str) -> str | None:
    """Return a normalised absolute mount path, or None when ambiguous."""

    if not value or not value.startswith("/"):
        return None
    if "\x00" in value:
        return None
    if value == "/":
        return "/"
    if value.endswith("/"):
        return None
    if "//" in value:
        return None
    for segment in value.split("/")[1:]:
        if segment in {"", ".", ".."}:
            return None
    return value


def _normalise_mount_source(value: str) -> str | None:
    normalised = _normalise_mount_path(value)
    if normalised is not None:
        return normalised
    lowered = value.lower()
    if lowered in _PSEUDO_SOURCES:
        return lowered
    return None


def _path_is_ancestor(ancestor: str, path: str) -> bool:
    if ancestor == "/":
        return path == "/"
    return path == ancestor or path.startswith(ancestor.rstrip("/") + "/")


def _forbidden_source(source: str, spec: IsolationSpec) -> bool:
    entries = tuple(FORBIDDEN_PATHS_REQUIRED | spec.forbidden_paths)
    for entry in entries:
        if not isinstance(entry, str) or not entry.startswith("/"):
            continue
        if entry == source:
            return True
        if _path_is_ancestor(entry, source):
            return True
    return False


def _check_mounts(mounts: tuple[MountInfo, ...], spec: IsolationSpec, faults: list[Finding]) -> None:
    """Compare the normalised observed mount table with the expected layout."""

    expected: tuple[ExpectedMount, ...] = expected_mount_layout(spec)
    expected_by_target = {mount.target: mount for mount in expected}
    normalised: list[tuple[str, str, str, bool]] = []
    for mount in mounts:
        source = _normalise_mount_source(mount.source)
        target = _normalise_mount_path(mount.target)
        if source is None or target is None:
            faults.append(
                Finding(
                    IsolationReason.ATTESTATION_INCOMPLETE,
                    "mount source or target is not a normalised path",
                )
            )
            continue
        normalised.append((source, target, mount.fstype, mount.readonly))

    seen_targets: set[str] = set()
    for source, target, fstype, readonly in normalised:
        if target in seen_targets:
            faults.append(
                Finding(IsolationReason.ATTESTATION_INCOMPLETE, f"duplicate mount target {target}")
            )
        seen_targets.add(target)
        if source in HOST_SOCKET_PATHS or target in HOST_SOCKET_PATHS:
            faults.append(
                Finding(
                    IsolationReason.HOST_SOCKET_REACHABLE,
                    f"host runtime socket is mounted at {target}",
                )
            )
        if _forbidden_source(source, spec):
            faults.append(
                Finding(IsolationReason.FORBIDDEN_MOUNT, f"forbidden host path {source} is mounted")
            )
        expected_mount = expected_by_target.get(target)
        if expected_mount is None:
            if target == "/":
                faults.append(Finding(IsolationReason.ROOT_WRITABLE, "sandbox root mount is unexpected"))
            elif readonly is not True:
                faults.append(
                    Finding(
                        IsolationReason.WRITABLE_MOUNT,
                        f"unexpected writable mount at {target}",
                    )
                )
            else:
                faults.append(
                    Finding(IsolationReason.FORBIDDEN_MOUNT, f"unexpected mount at {target}")
                )
            continue
        if source != expected_mount.source:
            faults.append(
                Finding(
                    IsolationReason.FORBIDDEN_MOUNT,
                    f"mount at {target} has an unexpected source",
                )
            )
        if fstype != expected_mount.fstype:
            faults.append(
                Finding(IsolationReason.FORBIDDEN_MOUNT, f"mount at {target} has an unexpected type")
            )
        if readonly is not expected_mount.readonly:
            reason = (
                IsolationReason.ROOT_WRITABLE
                if target == "/"
                else IsolationReason.WRITABLE_MOUNT
            )
            faults.append(Finding(reason, f"mount at {target} has the wrong read-only flag"))

    for target in expected_by_target:
        if target not in seen_targets:
            faults.append(
                Finding(
                    IsolationReason.ATTESTATION_INCOMPLETE,
                    f"expected mount target {target} was not reported",
                )
            )


def _check_network(state: NetworkState, spec: IsolationSpec, faults: list[Finding]) -> None:
    egress = spec.allowed_egress
    if state.has_netns is not True:
        faults.append(Finding(IsolationReason.NAMESPACE_MISSING, "network namespace is shared"))
    if state.routes:
        faults.append(
            Finding(
                IsolationReason.EGRESS_NOT_BLOCKED,
                "routing table is not empty: " + ", ".join(sorted(state.routes)),
            )
        )
    if state.dns_resolvers and egress.deny_dns:
        faults.append(Finding(IsolationReason.DNS_NOT_BLOCKED, "DNS resolvers are configured"))
    if egress.deny_ipv6 and state.ipv6_disabled is not True:
        faults.append(
            Finding(
                IsolationReason.EGRESS_NOT_BLOCKED,
                "IPv6 egress is not disabled by the observed environment",
            )
        )
    if state.metadata_reachable and egress.deny_metadata:
        faults.append(Finding(IsolationReason.METADATA_REACHABLE, "metadata service is reachable"))
    if state.host_loopback_reachable:
        faults.append(
            Finding(IsolationReason.EGRESS_NOT_BLOCKED, "host loopback services are reachable")
        )


def _check_resources(state: ResourceState, spec: IsolationSpec, faults: list[Finding]) -> None:
    """Observed limits must be at least as strict as the frozen spec.

    The valid domain (positive, finite, below the "unlimited" sentinel) is
    enforced in :func:`_observation_fault`, so an out-of-domain value is already
    ``ATTESTATION_INCOMPLETE`` and never reaches this comparison.
    """

    cgroup = spec.cgroup
    bounds = (
        ("scratch_bytes", state.scratch_bytes, spec.scratch_bytes),
        ("cpu_seconds", state.cpu_seconds, cgroup.cpu_seconds),
        ("cpu_quota_percent", state.cpu_quota_percent, cgroup.cpu_quota_percent),
        ("memory_bytes", state.memory_bytes, cgroup.memory_bytes),
        ("pids_max", state.pids_max, cgroup.pids_max),
        ("timeout_s", state.timeout_s, cgroup.timeout_s),
    )
    for label, observed, allowed in bounds:
        if observed > allowed:
            faults.append(
                Finding(
                    IsolationReason.RESOURCE_LIMIT_MISSING,
                    f"{label} limit {observed} is weaker than the spec's {allowed}",
                )
            )


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def verify_environment(attestor: EnvironmentAttestor, spec: IsolationSpec) -> IsolationReport:
    """Compare observed environment facts against ``spec``.

    Every attestor read is attempted; a read that cannot be performed, or that
    returns a malformed observation, yields ``ATTESTATION_INCOMPLETE`` and a
    non-ok report.  Ordering of the findings is deterministic.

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
    for method in _READ_ORDER:
        value, missing_reason = _call(attestor, method, findings)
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
    resources = observations["read_resource_limits"]

    if uid is not _MISSING:
        _check_uid(uid, spec, findings)  # type: ignore[arg-type]
    if namespaces is not _MISSING:
        _check_namespaces(namespaces, spec, findings)  # type: ignore[arg-type]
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
    if resources is not _MISSING:
        _check_resources(resources, spec, findings)  # type: ignore[arg-type]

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

    def read_resource_limits(self) -> ResourceState:
        raise self._refuse("read_resource_limits")


__all__ = [
    "AttestationIncomplete",
    "CapabilityState",
    "EnvironmentAttestor",
    "ExpectedMount",
    "Finding",
    "HOST_SOCKET_PATHS",
    "IsolationReport",
    "LiveAttestor",
    "MountInfo",
    "NamespaceState",
    "NetworkState",
    "ResourceState",
    "SeccompState",
    "UidState",
    "verify_environment",
]
