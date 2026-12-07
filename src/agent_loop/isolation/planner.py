"""Deterministic, shell-free sandbox plan derivation (A04).

Threat boundary
---------------
A :class:`SandboxPlan` is derived from an already validated
:class:`~agent_loop.isolation.spec.IsolationSpec`.  It is a *descriptive*
artefact for the protected launcher: it says which wrapper arguments and which
environment the launcher must use to obtain the boundary the spec describes.
It is deliberately not executable on its own:

* the plan is a plain argv list, never a shell string.  :meth:`render_command`
  is display/audit only and is never handed to ``subprocess`` with ``shell=True``;
* ``--seccomp 3`` names file descriptor 3, which the launcher must open from the
  pinned, compiled profile identified by ``plan.seccomp_profile``.  The plan does
  not embed the profile body and does not execute anything;
* the environment is built from a fixed allowlist with ``--clearenv`` first, so
  no host variable (token, proxy, credential) can be inherited by accident;
* no writable host bind exists except the dedicated broker unix socket that the
  protected supervisor is expected to place below ``/run/agent-loop/``.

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

#: Only these variables may cross into the sandbox, and only with these values.
SAFE_ENV: tuple[tuple[str, str], ...] = (
    ("HOME", SCRATCH_PATH),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("TMPDIR", f"{SCRATCH_PATH}/tmp"),
    ("TZ", "UTC"),
)
ENV_ALLOWLIST: frozenset[str] = frozenset(name for name, _ in SAFE_ENV)

#: Minimal read-only runtime and source snapshot; nothing else is visible.
MINIMAL_READONLY_BINDS: tuple[str, ...] = (
    "/bin",
    "/lib",
    "/lib64",
    "/usr",
    "/workspace",
)

#: Working directory inside the sandbox (writable scratch, not a host bind).
WORKSPACE_PATH = f"{SCRATCH_PATH}/workspace"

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
class SandboxPlan:
    """Immutable launcher plan mirroring one validated :class:`IsolationSpec`.

    ``argv`` is the complete wrapper argv (without a payload command).  All
    fields mirror the spec so a reviewer can diff plan against policy without
    re-deriving anything.
    """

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

    @property
    def env_map(self) -> dict[str, str]:
        """Return the sandbox environment as a fresh mapping."""

        return dict(self.env)

    def with_payload(self, command: tuple[str, ...] | list[str]) -> SandboxPlan:
        """Return a new plan carrying ``command`` as the sandboxed payload."""

        payload = _normalise_command(command)
        return replace(self, payload=payload, argv=self.argv + ("--",) + payload)

    def render_command(self) -> str:
        """Render the plan for human display only; never execute this string."""

        return shlex.join(self.argv)

    def executable_argv(self) -> tuple[str, ...]:
        """Return the wrapper argv including the payload, ready for a launcher.

        This is still only a description: the caller (the protected launcher)
        must have opened :data:`SECCOMP_FD` and must run with the pinned image.
        """

        if not self.payload:
            raise IsolationError(
                IsolationReason.SPEC_INVALID,
                "plan has no payload; use with_payload() before launching",
            )
        return self.argv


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

    Args:
        spec: the isolation policy.  Validated here; an invalid spec raises.
        command: optional argv payload.  A shell binary is refused because the
            boundary is a declarative argv exec, not a shell.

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

    argv: list[str] = [WRAPPER_BIN]
    argv += ["--unshare-all", "--unshare-net", "--new-session", "--die-with-parent"]
    argv += ["--cap-drop", "ALL"]
    argv += ["--clearenv"]
    for name, value in SAFE_ENV:
        argv += ["--setenv", name, value]
    for source, target in readonly_binds:
        argv += ["--ro-bind", source, target]
    argv += ["--size", str(spec.scratch_bytes), "--tmpfs", SCRATCH_PATH]
    argv += ["--dir", WORKSPACE_PATH]
    argv += ["--bind", socket, socket]
    argv += ["--proc", "/proc", "--dev", "/dev"]
    argv += ["--tmpfs", "/tmp"]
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
    )
    if command is None:
        return plan
    return plan.with_payload(command)


__all__ = [
    "ENV_ALLOWLIST",
    "MAX_COMMAND_ARGS",
    "MAX_COMMAND_ARG_CHARS",
    "MINIMAL_READONLY_BINDS",
    "SAFE_ENV",
    "SECCOMP_FD",
    "SHELL_BINARIES",
    "SandboxPlan",
    "WORKSPACE_PATH",
    "WRAPPER_BIN",
    "plan_sandbox",
]
