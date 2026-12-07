"""Shared sandbox layout vocabulary for spec, planner and attestor (A04).

Threat boundary
---------------
This module is the single source of truth for *where* the sandbox layout places
things: the read-only runtime binds, the size-limited scratch root and its
subdirectories, the broker socket mount and the two pseudo-filesystem mounts.
Keeping it dependency-free lets the policy validator, the plan builder and the
attestor all derive the same layout instead of each assuming their own, so a
policy that contradicts the planned layout is refused before any launcher sees
it.

The constants are control-plane values.  They are never derived from untrusted
data.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Root of the sandbox mount namespace.
ROOT_PATH = "/"

#: Dedicated writable scratch root (one bounded tmpfs).
SCRATCH_PATH = "/scratch"

#: Scratch subdirectories created by the plan (inside the bounded tmpfs).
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

#: Pseudo-filesystem mounts and their sources.
PROC_TARGET = "/proc"
DEV_TARGET = "/dev"
#: ``--dev /dev`` establishes a devpts child mount for terminals in addition to
#: the /dev device mount.  A parent remount does not make the child read-only, so
#: the child is modelled explicitly and remounted read-only too.
DEV_PTS_TARGET = "/dev/pts"
PROC_SOURCE = "proc"
DEV_SOURCE = "tmpfs"
DEV_PTS_SOURCE = "devpts"
TMPFS_SOURCE = "tmpfs"

#: Source spellings that are not host paths.
PSEUDO_SOURCES: frozenset[str] = frozenset({"tmpfs", "proc", "devtmpfs", "devpts", "none"})


@dataclass(frozen=True, slots=True)
class ExpectedMount:
    """One mount a compliant launcher must establish."""

    source: str
    target: str
    readonly: bool
    fstype: str


def mount_layout_for(broker_socket: str) -> tuple[ExpectedMount, ...]:
    """Return the exact mount layout for one broker socket path."""

    if not isinstance(broker_socket, str) or not broker_socket:
        raise ValueError("broker_socket must be a non-empty string")
    layout: list[ExpectedMount] = [
        ExpectedMount(source=TMPFS_SOURCE, target=ROOT_PATH, readonly=True, fstype="tmpfs")
    ]
    for path in MINIMAL_READONLY_BINDS:
        layout.append(ExpectedMount(source=path, target=path, readonly=True, fstype="none"))
    layout.append(
        ExpectedMount(source=TMPFS_SOURCE, target=SCRATCH_PATH, readonly=False, fstype="tmpfs")
    )
    layout.append(
        ExpectedMount(source=broker_socket, target=broker_socket, readonly=False, fstype="none")
    )
    layout.append(
        ExpectedMount(source=PROC_SOURCE, target=PROC_TARGET, readonly=True, fstype="proc")
    )
    layout.append(
        ExpectedMount(source=DEV_SOURCE, target=DEV_TARGET, readonly=True, fstype="tmpfs")
    )
    layout.append(
        ExpectedMount(
            source=DEV_PTS_SOURCE,
            target=DEV_PTS_TARGET,
            readonly=True,
            fstype="devpts",
        )
    )
    return tuple(layout)


def planned_host_sources(broker_socket: str) -> tuple[str, ...]:
    """Host-side paths the plan exposes read-only or as the single socket bind."""

    return (*MINIMAL_READONLY_BINDS, broker_socket)


def planned_sandbox_paths() -> tuple[str, ...]:
    """Sandbox targets and directories created by the plan."""

    return (
        ROOT_PATH,
        SCRATCH_PATH,
        SCRATCH_TMP_PATH,
        WORKSPACE_PATH,
        PROC_TARGET,
        DEV_TARGET,
        DEV_PTS_TARGET,
    )


__all__ = [
    "DEV_PTS_SOURCE",
    "DEV_PTS_TARGET",
    "DEV_SOURCE",
    "DEV_TARGET",
    "ExpectedMount",
    "MINIMAL_READONLY_BINDS",
    "PSEUDO_SOURCES",
    "PROC_SOURCE",
    "PROC_TARGET",
    "ROOT_PATH",
    "SCRATCH_PATH",
    "SCRATCH_TMP_PATH",
    "TMPFS_SOURCE",
    "WORKSPACE_PATH",
    "mount_layout_for",
    "planned_host_sources",
    "planned_sandbox_paths",
]
