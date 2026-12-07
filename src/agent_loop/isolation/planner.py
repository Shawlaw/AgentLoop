"""Deterministic, shell-free sandbox plan derivation (A04).

Threat boundary
---------------
A :class:`SandboxPlan` is derived from an already validated
:class:`~agent_loop.isolation.spec.IsolationSpec`.  It is a *descriptive*
artefact for the protected launcher: it states the wrapper arguments, the exact
mount layout, the environment and the launcher obligations the supervisor must
satisfy.  It is deliberately not executable on its own:

* the plan is a plain argv list, never a shell string.  :meth:`render_command`
  is display/audit only and is never handed to ``subprocess`` with ``shell=True``;
* the root is an empty tmpfs remounted read-only (``--tmpfs /`` then
  ``--remount-ro /``), the only writable area is one size-limited scratch tmpfs,
  and the only writable bind is the dedicated broker unix socket;
* there is exactly one ``--size`` budget and no second unbounded ``/tmp``
  tmpfs: ``TMPDIR``/``HOME`` live inside the bounded scratch area;
* ``--seccomp 3`` names file descriptor 3, which the launcher must open from the
  pinned, compiled profile identified by ``plan.seccomp_profile``;
* cgroup, wall-clock timeout and privilege settings are not argv flags, so they
  are emitted as explicit :class:`LauncherObligation` records and
  :meth:`SandboxPlan.executable_argv` refuses to hand out argv until every
  obligation has been acknowledged by the caller, so the supervisor cannot
  silently drop them;
* the environment is built from a fixed allowlist with ``--clearenv`` first, so
  no host variable (token, proxy, credential) can be inherited by accident.

Running the plan for real requires a protected Linux launcher, a pinned OCI
image and kernel-level enforcement.  None of that exists on a Windows
development host, so real execution stays BLOCKED (see ``README.md``).
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field, replace

from .errors import IsolationError, IsolationReason
from .spec import (
    BROKER_SOCKET_PREFIX,
    SCRATCH_PATH,
    CgroupLimits,
    IsolationSpec,
    validate,
)

#: bubblewrap-compatible wrapper binary used by the plan vocabulary.
WRAPPER_BIN = "bwrap"

#: Conventional file descriptor the launcher must use for the compiled profile.
SECCOMP_FD = 3

#: Root of the sandbox mount namespace.
ROOT_PATH = "/"

#: Scratch subdirectories (created by the plan, inside the bounded tmpfs).
SCRATCH_TMP_PATH = f"{SCRATCH_PATH}/tmp"
WORKSPACE_PATH = f"{SCRATCH_PATH}/workspace"

#: Minimal read-only runtime and source snapshot; nothing else is visible.
MINIMAL_READONLY_BINDS: tuple[str, ...] = (
    "/bin",
    "/lib",
    "/lib64",
    "/usr",
    "/workspace",
)

#: Pseudo-filesystem sources used by the plan vocabulary.
PROC_SOURCE = "proc"
DEV_SOURCE = "tmpfs"
TMPFS_SOURCE = "tmpfs"

#: Only these variables may cross into the sandbox, and only with these values.
SAFE_ENV: tuple[tuple[str, str], ...] = (
    ("HOME", SCRATCH_PATH),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("TMPDIR", SCRATCH_TMP_PATH),
    ("TZ", "UTC"),
)
ENV_ALLOWLIST: frozenset[str] = frozenset(name for name, _ in SAFE_ENV)

MAX_COMMAND_ARGS = 64
MAX_COMMAND_ARG_CHARS = 4096

SHELL_BINARIES: frozenset[str] = frozenset(
    {
        "bash",
        "csh",
        "cmd",
        "cmd.exe",
        "dash",
        "fish",
        "ksh",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "sh",
        "tcsh",
        "zsh",
    }
)


@dataclass(frozen=True, slots=True)
class ExpectedMount:
    """One mount the attestor expects to observe inside the sandbox."""

    source: str
    target: str
    readonly: bool
    fstype: str


@dataclass(frozen=True, slots=True)
class LauncherObligation:
    """A requirement the launcher must satisfy outside the wrapper argv.

    The kernel-level limits (cgroup, wall clock, identity) are not bwrap flags,
    so they are recorded here and must be acknowledged before argv is released.
    """

    name: str
    requirements: tuple[tuple[str, str], ...]

    def render(self) -> str:
        body = ", ".join(f"{key}={value}" for key, value in self.requirements)
        return f"{self.name}: {body}"


@dataclass(frozen=True, slots=True)
class SandboxPlan:
    """Immutable launcher plan mirroring one validated :class:`IsolationSpec`."""

    argv: tuple[str, ...]
    payload: tuple[str, ...]
    env: tuple[tuple[str, str], ...]
    worker_uid: int
    worker_gid: int
    broker_uid: int
    broker_gid: int
    namespaces: tuple[str, ...]
    capabilities_dropped: tuple[str, ...]
    seccomp_profile: str
    seccomp_fd: int
    root_readonly: bool
    scratch_bytes: int
    scratch_path: str
    cgroup: CgroupLimits
    broker_socket: str
    deny_dns: bool
    deny_ipv6: bool
    deny_metadata: bool
    readonly_binds: tuple[tuple[str, str], ...]
    writable_binds: tuple[tuple[str, str], ...]
    forbidden_paths: tuple[str, ...]
    mount_layout: tuple[ExpectedMount, ...]
    obligations: tuple[LauncherObligation, ...]

    @property
    def env_map(self) -> dict[str, str]:
        """Return the sandbox environment as a fresh mapping."""

        return dict(self.env)

    @property
    def obligation_names(self) -> frozenset[str]:
        return frozenset(obligation.name for obligation in self.obligations)

    def with_payload(self, command: tuple[str, ...] | list[str]) -> SandboxPlan:
        """Return a new plan carrying ``command`` as the sandboxed payload."""

        payload = _normalise_command(command)
        return replace(self, payload=payload, argv=self.argv + ("--",) + payload)

    def render_command(self) -> str:
        """Render the plan for human display only; never execute this string."""

        return shlex.join(self.argv)

    def render_obligations(self) -> tuple[str, ...]:
        """Render the launcher obligations for evidence/audit output."""

        return tuple(obligation.render() for obligation in self.obligations)

    def executable_argv(self, *, acknowledged_obligations: frozenset[str] | None = None) -> tuple[str, ...]:
        """Return argv including the payload, but only once obligations are met.

        Raises:
            IsolationError: ``SPEC_INVALID`` when there is no payload or when the
                caller has not acknowledged every launcher obligation.
        """

        if not self.payload:
            raise IsolationError(
                IsolationReason.SPEC_INVALID,
                "plan has no payload; use with_payload() before launching",
            )
        acknowledged = (
            frozenset(acknowledged_obligations)
            if acknowledged_obligations is not None
            else frozenset()
        )
        missing = sorted(self.obligation_names - acknowledged)
        if missing:
            raise IsolationError(
                IsolationReason.SPEC_INVALID,
                "launcher obligations not acknowledged: " + ", ".join(missing),
            )
        return self.argv


def expected_mount_layout(spec: IsolationSpec) -> tuple[ExpectedMount, ...]:
    """Return the exact mount layout a compliant launcher must establish."""

    layout: list[ExpectedMount] = [
        ExpectedMount(source=TMPFS_SOURCE, target=ROOT_PATH, readonly=True, fstype="tmpfs")
    ]
    for path in MINIMAL_READONLY_BINDS:
        layout.append(ExpectedMount(source=path, target=path, readonly=True, fstype="none"))
    layout.append(
        ExpectedMount(source=TMPFS_SOURCE, target=SCRATCH_PATH, readonly=False, fstype="tmpfs")
    )
    layout.append(
        ExpectedMount(
            source=spec.allowed_egress.broker_socket,
            target=spec.allowed_egress.broker_socket,
            readonly=False,
            fstype="none",
        )
    )
    layout.append(ExpectedMount(source=PROC_SOURCE, target="/proc", readonly=True, fstype="proc"))
    layout.append(ExpectedMount(source=DEV_SOURCE, target="/dev", readonly=True, fstype="tmpfs"))
    return tuple(layout)


def launcher_obligations(spec: IsolationSpec) -> tuple[LauncherObligation, ...]:
    """Return every requirement the launcher must satisfy outside argv."""

    return (
        LauncherObligation(
            name="privilege",
            requirements=(
                ("worker_uid", str(spec.worker_uid)),
                ("worker_gid", str(spec.worker_gid)),
                ("broker_uid", str(spec.broker_uid)),
                ("broker_gid", str(spec.broker_gid)),
                ("no_new_privs", "enabled"),
                ("capabilities", "ALL dropped"),
                ("seccomp_profile", spec.seccomp_profile),
                ("seccomp_fd", str(SECCOMP_FD)),
            ),
        ),
        LauncherObligation(
            name="cgroup",
            requirements=(
                ("cpu_seconds", str(spec.cgroup.cpu_seconds)),
                ("cpu_quota_percent", str(spec.cgroup.cpu_quota_percent)),
                ("memory_bytes", str(spec.cgroup.memory_bytes)),
                ("pids_max", str(spec.cgroup.pids_max)),
            ),
        ),
        LauncherObligation(
            name="timeout",
            requirements=(
                ("timeout_s", str(spec.cgroup.timeout_s)),
                ("kill_at_deadline", "true"),
            ),
        ),
        LauncherObligation(
            name="root",
            requirements=(("read_only", "true"),),
        ),
        LauncherObligation(
            name="scratch",
            requirements=(
                ("bytes", str(spec.scratch_bytes)),
                ("only_writable_path", SCRATCH_PATH),
            ),
        ),
        LauncherObligation(
            name="mounts",
            requirements=(
                (
                    "layout",
                    ",".join(f"{mount.source}->{mount.target}" for mount in expected_mount_layout(spec)),
                ),
            ),
        ),
        LauncherObligation(
            name="broker_socket",
            requirements=(
                ("path", spec.allowed_egress.broker_socket),
                ("readonly", "false"),
                ("prefix", BROKER_SOCKET_PREFIX),
            ),
        ),
    )


def _normalise_command(command: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    if isinstance(command, str):
        raise IsolationError(
            IsolationReason.SPEC_INVALID,
            "command must be an argv sequence, never a shell string",
        )
    if not isinstance(command, (tuple, list)):
        raise IsolationError(IsolationReason.SPEC_INVALID, "command must be a tuple or list")
    if len(command) > MAX_COMMAND_ARGS:
        raise IsolationError(
            IsolationReason.SPEC_INVALID, f"command has more than {MAX_COMMAND_ARGS} arguments"
        )
    normalised: list[str] = []
    for index, element in enumerate(command):
        if not isinstance(element, str):
            raise IsolationError(IsolationReason.SPEC_INVALID, f"command[{index}] must be a str")
        if not element:
            raise IsolationError(IsolationReason.SPEC_INVALID, f"command[{index}] must not be empty")
        if "\x00" in element:
            raise IsolationError(IsolationReason.SPEC_INVALID, f"command[{index}] contains NUL")
        if len(element) > MAX_COMMAND_ARG_CHARS:
            raise IsolationError(
                IsolationReason.SPEC_INVALID,
                f"command[{index}] exceeds {MAX_COMMAND_ARG_CHARS} characters",
            )
        normalised.append(element)
    if not normalised:
        raise IsolationError(IsolationReason.SPEC_INVALID, "command must not be empty")
    first = normalised[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    if first in SHELL_BINARIES:
        raise IsolationError(
            IsolationReason.SPEC_INVALID, f"payload must not be a shell ({first})"
        )
    return tuple(normalised)


def plan_sandbox(
    spec: IsolationSpec,
    command: tuple[str, ...] | list[str] | None = None,
) -> SandboxPlan:
    """Derive the deterministic launcher plan for a validated ``spec``.

    Raises:
        TypeError: if ``spec`` is not an :class:`IsolationSpec`.
        IsolationError: if the spec is invalid or the payload is not a safe argv.
    """

    if not isinstance(spec, IsolationSpec):
        raise TypeError("spec must be an IsolationSpec")
    validate(spec)

    socket = spec.allowed_egress.broker_socket
    readonly_binds = tuple((path, path) for path in MINIMAL_READONLY_BINDS)
    writable_binds = ((socket, socket),)
    layout = expected_mount_layout(spec)

    argv: list[str] = [WRAPPER_BIN]
    argv += ["--unshare-all", "--unshare-net", "--new-session", "--die-with-parent"]
    argv += ["--cap-drop", "ALL"]
    argv += ["--clearenv"]
    for name, value in SAFE_ENV:
        argv += ["--setenv", name, value]
    argv += ["--tmpfs", ROOT_PATH]
    for source, destination in readonly_binds:
        argv += ["--ro-bind", source, destination]
    argv += ["--size", str(spec.scratch_bytes), "--tmpfs", SCRATCH_PATH]
    argv += ["--dir", SCRATCH_TMP_PATH, "--dir", WORKSPACE_PATH]
    argv += ["--bind", socket, socket]
    argv += ["--proc", "/proc", "--dev", "/dev"]
    argv += ["--remount-ro", ROOT_PATH]
    argv += ["--chdir", WORKSPACE_PATH]
    argv += ["--uid", str(spec.worker_uid), "--gid", str(spec.worker_gid)]
    argv += ["--seccomp", str(SECCOMP_FD)]

    plan = SandboxPlan(
        argv=tuple(argv),
        payload=(),
        env=SAFE_ENV,
        worker_uid=spec.worker_uid,
        worker_gid=spec.worker_gid,
        broker_uid=spec.broker_uid,
        broker_gid=spec.broker_gid,
        namespaces=tuple(sorted(spec.namespaces)),
        capabilities_dropped=tuple(sorted(spec.capabilities_to_drop)),
        seccomp_profile=spec.seccomp_profile,
        seccomp_fd=SECCOMP_FD,
        root_readonly=spec.root_readonly,
        scratch_bytes=spec.scratch_bytes,
        scratch_path=SCRATCH_PATH,
        cgroup=spec.cgroup,
        broker_socket=socket,
        deny_dns=spec.allowed_egress.deny_dns,
        deny_ipv6=spec.allowed_egress.deny_ipv6,
        deny_metadata=spec.allowed_egress.deny_metadata,
        readonly_binds=readonly_binds,
        writable_binds=writable_binds,
        forbidden_paths=tuple(sorted(spec.forbidden_paths)),
        mount_layout=layout,
        obligations=launcher_obligations(spec),
    )
    if command is None:
        return plan
    return plan.with_payload(command)


__all__ = [
    "DEV_SOURCE",
    "ENV_ALLOWLIST",
    "ExpectedMount",
    "LauncherObligation",
    "MAX_COMMAND_ARGS",
    "MAX_COMMAND_ARG_CHARS",
    "MINIMAL_READONLY_BINDS",
    "PROC_SOURCE",
    "ROOT_PATH",
    "SAFE_ENV",
    "SCRATCH_TMP_PATH",
    "SECCOMP_FD",
    "SHELL_BINARIES",
    "SandboxPlan",
    "TMPFS_SOURCE",
    "WORKSPACE_PATH",
    "WRAPPER_BIN",
    "expected_mount_layout",
    "launcher_obligations",
    "plan_sandbox",
]
