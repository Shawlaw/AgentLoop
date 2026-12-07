"""Frozen isolation specification for one AgentLoop sandbox (A04).

Threat boundary
---------------
An :class:`IsolationSpec` is control-plane policy.  It describes the boundary a
protected launcher *must* establish for one sandbox (model adapter or candidate
executor).  It is authored by the trusted supervisor and never derived from
Issue text, a diff, model output, repository configuration or any other
untrusted data path.

:func:`validate` is a pure, deterministic, fail-closed check of that policy.
Every invariant the runtime boundary depends on is verified here, so a weakened
or incomplete specification is rejected before any launcher sees it.  Validation
proves the *shape* of the policy only; it does not prove the boundary exists.
Runtime proof requires :mod:`agent_loop.isolation.attestor` and, for a hosted
runner or an isolation VM, remains BLOCKED (see ``README.md``).

Design notes
------------
* ``frozenset`` fields keep the specification hashable and immutable; a caller
  cannot weaken a spec after :func:`validate` has accepted it.
* ``worker_uid``/``worker_gid`` identify the sandboxed process.  The brief names
  the UID pair; a process identity also needs a GID, so both are part of the
  frozen spec and both are validated (nonzero, distinct, in range).
* ``broker_uid``/``broker_gid`` identify the protected broker domain.  Their
  separation from the sandbox identity is a specification invariant; proving it
  at runtime is the launcher/attestor job and is BLOCKED locally.
* ``forbidden_paths`` mixes host absolute paths and blocked endpoint literals
  (metadata addresses).  Both are things the sandbox must never be able to
  reach; the attestor and the mock runner interpret the path-shaped entries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .errors import IsolationError, IsolationReason
from .layout import ROOT_PATH, SCRATCH_PATH, mount_layout_for

# --------------------------------------------------------------------------
# Required policy vocabulary
# --------------------------------------------------------------------------

REQUIRED_NAMESPACES: frozenset[str] = frozenset({"pid", "mount", "user", "net", "ipc"})
KNOWN_NAMESPACES: frozenset[str] = REQUIRED_NAMESPACES | frozenset({"uts", "cgroup"})

REQUIRED_CAPABILITIES_TO_DROP: frozenset[str] = frozenset(
    {
        "CAP_SYS_ADMIN",
        "CAP_NET_ADMIN",
        "CAP_SYS_PTRACE",
        "CAP_DAC_OVERRIDE",
        "CAP_SETUID",
        "CAP_SETGID",
    }
)

_EXTRA_KNOWN_CAPABILITIES = frozenset(
    {
        "CAP_AUDIT_CONTROL",
        "CAP_AUDIT_READ",
        "CAP_AUDIT_WRITE",
        "CAP_BLOCK_SUSPEND",
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
        "CAP_CHOWN",
        "CAP_DAC_READ_SEARCH",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_IPC_LOCK",
        "CAP_IPC_OWNER",
        "CAP_KILL",
        "CAP_LEASE",
        "CAP_LINUX_IMMUTABLE",
        "CAP_MAC_ADMIN",
        "CAP_MAC_OVERRIDE",
        "CAP_MKNOD",
        "CAP_NET_BIND_SERVICE",
        "CAP_NET_BROADCAST",
        "CAP_NET_RAW",
        "CAP_PERFMON",
        "CAP_SETFCAP",
        "CAP_SETPCAP",
        "CAP_SYS_BOOT",
        "CAP_SYS_CHROOT",
        "CAP_SYS_MODULE",
        "CAP_SYS_NICE",
        "CAP_SYS_PACCT",
        "CAP_SYS_RAWIO",
        "CAP_SYS_RESOURCE",
        "CAP_SYS_TIME",
        "CAP_SYS_TTY_CONFIG",
        "CAP_SYSLOG",
        "CAP_WAKE_ALARM",
    }
)
KNOWN_CAPABILITIES: frozenset[str] = _EXTRA_KNOWN_CAPABILITIES | REQUIRED_CAPABILITIES_TO_DROP

#: Host facilities the sandbox must never expose.  The path-shaped entries are
#: checked against mount sources; the literal entries are blocked endpoints.
FORBIDDEN_PATHS_REQUIRED: frozenset[str] = frozenset(
    {
        "/",
        "/proc",
        "/proc/sys",
        "/sys",
        "/dev",
        "/home",
        "/root",
        "/etc/shadow",
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/run/secrets",
        "169.254.169.254",
        "metadata.google.internal",
        "fd00:ec2::254",
    }
)

#: The only mount the sandbox may have that comes from the protected domain and
#: that must live in a dedicated short-lived directory.
BROKER_SOCKET_PREFIX = "/run/agent-loop/"

#: Dedicated writable scratch root.  Everything writable by candidate code lives
#: below this prefix (see :mod:`agent_loop.isolation.layout`); nothing else inside
#: the sandbox is writable.

MIN_SCRATCH_BYTES = 1 << 20
MAX_SCRATCH_BYTES = 8 << 30
MIN_MEMORY_BYTES = 16 << 20
MAX_MEMORY_BYTES = 64 << 30
MAX_CPU_SECONDS = 3600
MAX_CPU_QUOTA_PERCENT = 1000
MAX_PIDS = 4096
MAX_TIMEOUT_S = 7200
MAX_UID = 65535

DENIED_SECCOMP_PROFILES: frozenset[str] = frozenset({"none", "unconfined", "disabled", "default"})

_SECCOMP_ID = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")
_HOST_LITERAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


# --------------------------------------------------------------------------
# Value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CgroupLimits:
    """Kernel-enforced resource limits for one sandbox.

    ``cpu_seconds`` is the total CPU-time budget, ``cpu_quota_percent`` the
    bandwidth quota (100 == one core), ``memory_bytes`` the hard memory ceiling,
    ``pids_max`` the process ceiling and ``timeout_s`` the wall-clock ceiling
    after which the supervisor kills the sandbox.
    """

    cpu_seconds: int
    cpu_quota_percent: int
    memory_bytes: int
    pids_max: int
    timeout_s: int


@dataclass(frozen=True, slots=True)
class AllowedEgress:
    """The complete set of destinations the sandbox may reach.

    The only permitted destination is the broker's short-lived unix socket.
    DNS, IPv6 and the link-local metadata services must all be disabled; the
    flags are part of the frozen spec so weakening them is a validation error.
    """

    broker_socket: str
    deny_dns: bool = True
    deny_ipv6: bool = True
    deny_metadata: bool = True


@dataclass(frozen=True, slots=True)
class SpecFault:
    """One violated invariant, with a stable reason code."""

    reason: IsolationReason
    detail: str


@dataclass(frozen=True, slots=True)
class IsolationSpec:
    """Immutable description of the boundary a launcher must establish."""

    worker_uid: int
    worker_gid: int
    broker_uid: int
    broker_gid: int
    seccomp_profile: str
    scratch_bytes: int
    cgroup: CgroupLimits
    allowed_egress: AllowedEgress
    namespaces: frozenset[str] = field(default=REQUIRED_NAMESPACES)
    no_new_privs: bool = True
    capabilities_to_drop: frozenset[str] = field(default=REQUIRED_CAPABILITIES_TO_DROP)
    root_readonly: bool = True
    forbidden_paths: frozenset[str] = field(default=FORBIDDEN_PATHS_REQUIRED)


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_process_identity(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    identities = (
        ("worker_uid", spec.worker_uid),
        ("worker_gid", spec.worker_gid),
        ("broker_uid", spec.broker_uid),
        ("broker_gid", spec.broker_gid),
    )
    clean: dict[str, int] = {}
    for label, value in identities:
        if not _is_int(value):
            faults.append(SpecFault(IsolationReason.SPEC_INVALID, f"{label} must be an int"))
            continue
        if value == 0:
            faults.append(SpecFault(IsolationReason.UID_NOT_ISOLATED, f"{label} must not be 0"))
            continue
        if not 1 <= value <= MAX_UID:
            faults.append(SpecFault(IsolationReason.SPEC_INVALID, f"{label} out of range 1..{MAX_UID}"))
            continue
        clean[label] = value

    worker_uid = clean.get("worker_uid")
    broker_uid = clean.get("broker_uid")
    worker_gid = clean.get("worker_gid")
    broker_gid = clean.get("broker_gid")
    if worker_uid is not None and broker_uid is not None and worker_uid == broker_uid:
        faults.append(
            SpecFault(IsolationReason.UID_NOT_ISOLATED, "worker_uid must differ from broker_uid")
        )
    if worker_gid is not None and broker_gid is not None and worker_gid == broker_gid:
        faults.append(
            SpecFault(IsolationReason.UID_NOT_ISOLATED, "worker_gid must differ from broker_gid")
        )


def _check_namespaces(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    namespaces = spec.namespaces
    if not isinstance(namespaces, frozenset):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "namespaces must be a frozenset"))
        return
    unknown = sorted(str(item) for item in namespaces if item not in KNOWN_NAMESPACES)
    if unknown:
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, f"unknown namespaces: {', '.join(unknown)}"))
    for name in sorted(REQUIRED_NAMESPACES - {item for item in namespaces if isinstance(item, str)}):
        faults.append(SpecFault(IsolationReason.NAMESPACE_MISSING, f"namespace {name} is not unshared"))


def _check_privileges(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    if not isinstance(spec.no_new_privs, bool):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "no_new_privs must be a bool"))
    elif not spec.no_new_privs:
        faults.append(SpecFault(IsolationReason.NO_NEW_PRIVS_MISSING, "no_new_privs must be enabled"))

    dropped = spec.capabilities_to_drop
    if not isinstance(dropped, frozenset):
        faults.append(
            SpecFault(IsolationReason.SPEC_INVALID, "capabilities_to_drop must be a frozenset")
        )
    else:
        unknown = sorted(str(item) for item in dropped if item not in KNOWN_CAPABILITIES)
        if unknown:
            faults.append(
                SpecFault(IsolationReason.SPEC_INVALID, f"unknown capabilities: {', '.join(unknown)}")
            )
        for capability in sorted(REQUIRED_CAPABILITIES_TO_DROP - dropped):
            faults.append(
                SpecFault(IsolationReason.CAPABILITY_PRESENT, f"{capability} is not dropped")
            )


def _check_seccomp(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    profile = spec.seccomp_profile
    if not isinstance(profile, str):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "seccomp_profile must be a str"))
        return
    if not profile or profile in DENIED_SECCOMP_PROFILES:
        faults.append(
            SpecFault(IsolationReason.SECCOMP_MISSING, "a concrete seccomp profile id is required")
        )
        return
    if not _SECCOMP_ID.match(profile):
        faults.append(
            SpecFault(IsolationReason.SPEC_INVALID, "seccomp_profile is not a pinned profile id")
        )


def _string_entries(value: object) -> tuple[str, ...] | None:
    """Return sorted string entries for a frozenset field, or None if malformed."""

    if not isinstance(value, frozenset) or any(not isinstance(item, str) for item in value):
        return None
    return tuple(sorted(value))


def _is_ancestor(ancestor: str, path: str) -> bool:
    """True when ``path`` is ``ancestor`` or lives beneath it.

    The literal entry ``/`` means "the host root bind" and therefore is not
    treated as a prefix prohibition: every sandbox-internal path is not "beneath
    host /" in the mount sense.
    """

    if ancestor == "/":
        return path == "/"
    if ancestor == path:
        return True
    return path.startswith(ancestor.rstrip("/") + "/")


def _check_filesystem(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    if not isinstance(spec.root_readonly, bool):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "root_readonly must be a bool"))
    elif not spec.root_readonly:
        faults.append(SpecFault(IsolationReason.ROOT_WRITABLE, "sandbox root must be read-only"))

    entries = _string_entries(spec.forbidden_paths)
    if entries is None:
        faults.append(
            SpecFault(
                IsolationReason.SPEC_INVALID,
                "forbidden_paths must be a frozenset of strings",
            )
        )
        return
    for entry in entries:
        if not _valid_forbidden_entry(entry):
            faults.append(
                SpecFault(IsolationReason.SPEC_INVALID, f"invalid forbidden path entry {entry!r}")
            )
    for entry in sorted(FORBIDDEN_PATHS_REQUIRED - set(entries)):
        faults.append(SpecFault(IsolationReason.FORBIDDEN_MOUNT, f"{entry} must be forbidden"))


def _valid_forbidden_entry(entry: str) -> bool:
    if not entry or "\x00" in entry:
        return False
    if entry.startswith("/"):
        if entry == "/":
            return True
        parts = entry.split("/")
        return all(part not in {"", ".", ".."} for part in parts[1:])
    return bool(_HOST_LITERAL.match(entry))


def _check_limits(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    scratch = spec.scratch_bytes
    if not _is_int(scratch):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "scratch_bytes must be an int"))
    elif not MIN_SCRATCH_BYTES <= scratch <= MAX_SCRATCH_BYTES:
        faults.append(
            SpecFault(
                IsolationReason.RESOURCE_LIMIT_MISSING,
                f"scratch_bytes must be within {MIN_SCRATCH_BYTES}..{MAX_SCRATCH_BYTES}",
            )
        )

    cgroup = spec.cgroup
    if not isinstance(cgroup, CgroupLimits):
        faults.append(
            SpecFault(IsolationReason.RESOURCE_LIMIT_MISSING, "cgroup limits are required")
        )
        return
    bounds = (
        ("cpu_seconds", cgroup.cpu_seconds, 1, MAX_CPU_SECONDS),
        ("cpu_quota_percent", cgroup.cpu_quota_percent, 1, MAX_CPU_QUOTA_PERCENT),
        ("memory_bytes", cgroup.memory_bytes, MIN_MEMORY_BYTES, MAX_MEMORY_BYTES),
        ("pids_max", cgroup.pids_max, 1, MAX_PIDS),
        ("timeout_s", cgroup.timeout_s, 1, MAX_TIMEOUT_S),
    )
    for label, value, low, high in bounds:
        if not _is_int(value):
            faults.append(SpecFault(IsolationReason.SPEC_INVALID, f"cgroup.{label} must be an int"))
        elif not low <= value <= high:
            faults.append(
                SpecFault(
                    IsolationReason.RESOURCE_LIMIT_MISSING,
                    f"cgroup.{label} must be within {low}..{high}",
                )
            )


def _check_egress(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    egress = spec.allowed_egress
    if not isinstance(egress, AllowedEgress):
        faults.append(
            SpecFault(IsolationReason.SPEC_INVALID, "allowed_egress must be an AllowedEgress")
        )
        return

    # Socket/forbidden conflicts are validated against the complete planned
    # layout in :func:`_check_path_conflicts`; this check only owns the shape and
    # location of the socket itself.
    socket = egress.broker_socket
    if not isinstance(socket, str):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "broker_socket must be a str"))
    elif not _valid_forbidden_entry(socket) or not socket.startswith("/"):
        faults.append(SpecFault(IsolationReason.SPEC_INVALID, "broker_socket must be an absolute path"))
    elif not socket.startswith(BROKER_SOCKET_PREFIX):
        faults.append(
            SpecFault(
                IsolationReason.SPEC_INVALID,
                f"broker_socket must live below {BROKER_SOCKET_PREFIX}",
            )
        )
    elif "docker.sock" in socket or "containerd.sock" in socket:
        faults.append(
            SpecFault(IsolationReason.FORBIDDEN_MOUNT, "broker_socket must not be a host runtime socket")
        )

    for label, flag, reason, detail in (
        ("deny_dns", egress.deny_dns, IsolationReason.DNS_NOT_BLOCKED, "DNS must be disabled"),
        ("deny_ipv6", egress.deny_ipv6, IsolationReason.EGRESS_NOT_BLOCKED, "IPv6 egress must be disabled"),
        (
            "deny_metadata",
            egress.deny_metadata,
            IsolationReason.METADATA_REACHABLE,
            "metadata services must be unreachable",
        ),
    ):
        if not isinstance(flag, bool):
            faults.append(SpecFault(IsolationReason.SPEC_INVALID, f"{label} must be a bool"))
        elif not flag:
            faults.append(SpecFault(reason, detail))


def _check_path_conflicts(spec: IsolationSpec, faults: list[SpecFault]) -> None:
    """Validate forbidden paths against the *complete planned* layout.

    Semantics (explicit, both directions):

    * the entry ``/`` is the host-root **sentinel**.  It has exact-match meaning
      only: it conflicts solely if the plan actually binds the host root, which a
      compliant plan never does.  It is not treated as a prefix of everything;
    * a forbidden entry must not equal, cover (ancestor) or live inside
      (descendant) any planned host mount source - the mandatory read-only
      runtime binds and the broker socket.  Otherwise the policy forbids what the
      plan must mount, or claims a subtree of it is unreachable;
    * the writable scratch root is checked in both directions: the entry must not
      cover it (no writable area left) and must not live inside it (forbidding a
      subtree of the only writable area contradicts the declared plan);
    * the broker socket is checked in both directions as well.

    Sandbox targets other than scratch/socket are not compared to host-path
    forbidden entries: ``/proc`` in the forbidden set means "the *host* /proc",
    while ``/proc`` in the plan is a fresh procfs mount, so mixing namespaces
    would produce false conflicts.
    """

    entries = _string_entries(spec.forbidden_paths)
    egress = spec.allowed_egress
    if entries is None or not isinstance(egress, AllowedEgress):
        return
    socket = egress.broker_socket
    if not isinstance(socket, str) or not socket.startswith("/"):
        return
    try:
        layout = mount_layout_for(socket)
    except ValueError:  # pragma: no cover - guarded by the egress check
        return
    host_sources = tuple(mount.source for mount in layout if mount.source.startswith("/"))
    for entry in entries:
        if not entry.startswith("/"):
            continue
        if entry == ROOT_PATH:
            if ROOT_PATH in host_sources:
                faults.append(
                    SpecFault(
                        IsolationReason.FORBIDDEN_MOUNT,
                        "host root sentinel conflicts with a planned host-root bind",
                    )
                )
            continue
        detail: str | None = None
        for source in host_sources:
            if _is_ancestor(entry, source):
                detail = f"forbidden path {entry} covers planned mount source {source}"
                break
            if _is_ancestor(source, entry):
                detail = f"forbidden path {entry} lives inside planned mount source {source}"
                break
        if detail is None:
            if _is_ancestor(entry, SCRATCH_PATH):
                detail = f"forbidden path {entry} covers the writable scratch root"
            elif _is_ancestor(SCRATCH_PATH, entry):
                detail = f"forbidden path {entry} lives inside the writable scratch root"
            elif _is_ancestor(entry, socket):
                detail = f"forbidden path {entry} covers the broker socket"
            elif _is_ancestor(socket, entry):
                detail = f"forbidden path {entry} lives below the broker socket path"
        if detail is not None:
            faults.append(SpecFault(IsolationReason.FORBIDDEN_MOUNT, detail))


#: Ordered checks.  The order is part of the contract: it decides which single
#: reason :func:`validate` reports when several invariants are broken at once.
_CHECKS = (
    _check_process_identity,
    _check_namespaces,
    _check_privileges,
    _check_seccomp,
    _check_filesystem,
    _check_limits,
    _check_egress,
    _check_path_conflicts,
)


def find_faults(spec: IsolationSpec) -> tuple[SpecFault, ...]:
    """Return every violated invariant of ``spec`` in deterministic order."""

    if not isinstance(spec, IsolationSpec):
        return (SpecFault(IsolationReason.SPEC_INVALID, "spec must be an IsolationSpec"),)
    faults: list[SpecFault] = []
    for check in _CHECKS:
        check(spec, faults)
    return tuple(faults)


def validate(spec: IsolationSpec) -> None:
    """Fail closed unless ``spec`` satisfies every isolation invariant.

    Raises:
        IsolationError: carrying the first :class:`SpecFault` reason and detail.
        TypeError: if ``spec`` is not an :class:`IsolationSpec` (a program
            error, not untrusted input).
    """

    if not isinstance(spec, IsolationSpec):
        raise TypeError("spec must be an IsolationSpec")
    faults = find_faults(spec)
    if faults:
        first = faults[0]
        raise IsolationError(first.reason, first.detail)


__all__ = [
    "AllowedEgress",
    "BROKER_SOCKET_PREFIX",
    "CgroupLimits",
    "DENIED_SECCOMP_PROFILES",
    "FORBIDDEN_PATHS_REQUIRED",
    "IsolationSpec",
    "KNOWN_CAPABILITIES",
    "KNOWN_NAMESPACES",
    "MAX_CPU_QUOTA_PERCENT",
    "MAX_CPU_SECONDS",
    "MAX_MEMORY_BYTES",
    "MAX_PIDS",
    "MAX_SCRATCH_BYTES",
    "MAX_TIMEOUT_S",
    "MAX_UID",
    "MIN_MEMORY_BYTES",
    "MIN_SCRATCH_BYTES",
    "REQUIRED_CAPABILITIES_TO_DROP",
    "REQUIRED_NAMESPACES",
    "SCRATCH_PATH",
    "SpecFault",
    "find_faults",
    "validate",
]
