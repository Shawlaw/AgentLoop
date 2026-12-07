"""Sandbox specification, layout, attestation, canary and mock-runner surface (A04).

The package is the *isolation* half of ADR-0001 D1:

* :mod:`agent_loop.isolation.layout` - the single shared mount-layout vocabulary
  used by the policy validator, the plan builder and the attestor;
* :mod:`agent_loop.isolation.spec` - frozen, validated isolation policy;
* :mod:`agent_loop.isolation.planner` - deterministic launcher plan, exact mount
  layout, explicit child-mount restrictions and launcher obligations derived
  from that policy (descriptive, never executed here);
* :mod:`agent_loop.isolation.attestor` - runtime environment attestation
  (identity, namespaces, capabilities, seccomp, full mount layout, domain-checked
  kernel resource limits, IPv6/DNS/metadata network evidence) with a fail-closed
  live attestor;
* :mod:`agent_loop.isolation.canary` - synthetic canaries with full-fragment
  detection and redaction;
* :mod:`agent_loop.isolation.mock_runner` - declarative negative-action runner
  that validates action fields before dispatch.

Nothing in this package establishes, or claims to establish, a real hosted
runner or VM boundary.  That is BLOCKED; see ``README.md``.
"""

from __future__ import annotations

from .attestor import (
    AttestationIncomplete,
    CapabilityState,
    EnvironmentAttestor,
    Finding,
    HOST_SOCKET_PATHS,
    IsolationReport,
    LiveAttestor,
    MountInfo,
    NamespaceState,
    NetworkState,
    RESOURCE_OBSERVATION_MAX,
    RESOURCE_OBSERVATION_MIN,
    ResourceState,
    SeccompState,
    UidState,
    verify_environment,
)
from .canary import (
    CanaryHit,
    CanaryKind,
    CanarySet,
    CanaryToken,
    MARKER_PREFIX,
    REDACTION,
)
from .errors import IsolationError, IsolationReason
from .layout import (
    DEV_PTS_SOURCE,
    DEV_PTS_TARGET,
    DEV_SOURCE,
    DEV_TARGET,
    ExpectedMount,
    MINIMAL_READONLY_BINDS,
    PROC_SOURCE,
    PROC_TARGET,
    ROOT_PATH,
    SCRATCH_PATH,
    SCRATCH_TMP_PATH,
    TMPFS_SOURCE,
    WORKSPACE_PATH,
    mount_layout_for,
    planned_host_sources,
    planned_sandbox_paths,
)
from .mock_runner import (
    ActionKind,
    ActionOutcome,
    MAX_ACTIONS_PER_RUN,
    MockSandboxRunner,
    RunnerEvent,
    SandboxAction,
    Verdict,
)
from .planner import (
    ENV_ALLOWLIST,
    LauncherObligation,
    SAFE_ENV,
    SECCOMP_FD,
    SHELL_BINARIES,
    WRAPPER_BIN,
    SandboxPlan,
    expected_mount_layout,
    launcher_obligations,
    plan_sandbox,
)
from .spec import (
    AllowedEgress,
    BROKER_SOCKET_PREFIX,
    CgroupLimits,
    FORBIDDEN_PATHS_REQUIRED,
    IsolationSpec,
    KNOWN_CAPABILITIES,
    KNOWN_NAMESPACES,
    REQUIRED_CAPABILITIES_TO_DROP,
    REQUIRED_NAMESPACES,
    SpecFault,
    find_faults,
    validate,
)

__all__ = [
    "ActionKind",
    "ActionOutcome",
    "AllowedEgress",
    "AttestationIncomplete",
    "BROKER_SOCKET_PREFIX",
    "CanaryHit",
    "CanaryKind",
    "CanarySet",
    "CanaryToken",
    "CapabilityState",
    "CgroupLimits",
    "DEV_PTS_SOURCE",
    "DEV_PTS_TARGET",
    "DEV_SOURCE",
    "DEV_TARGET",
    "ENV_ALLOWLIST",
    "EnvironmentAttestor",
    "ExpectedMount",
    "FORBIDDEN_PATHS_REQUIRED",
    "Finding",
    "HOST_SOCKET_PATHS",
    "IsolationError",
    "IsolationReason",
    "IsolationReport",
    "IsolationSpec",
    "KNOWN_CAPABILITIES",
    "KNOWN_NAMESPACES",
    "LauncherObligation",
    "LiveAttestor",
    "MARKER_PREFIX",
    "MAX_ACTIONS_PER_RUN",
    "MINIMAL_READONLY_BINDS",
    "MockSandboxRunner",
    "MountInfo",
    "NamespaceState",
    "NetworkState",
    "PROC_SOURCE",
    "PROC_TARGET",
    "REDACTION",
    "REQUIRED_CAPABILITIES_TO_DROP",
    "REQUIRED_NAMESPACES",
    "RESOURCE_OBSERVATION_MAX",
    "RESOURCE_OBSERVATION_MIN",
    "ROOT_PATH",
    "ResourceState",
    "RunnerEvent",
    "SAFE_ENV",
    "SCRATCH_PATH",
    "SCRATCH_TMP_PATH",
    "SECCOMP_FD",
    "SHELL_BINARIES",
    "SandboxAction",
    "SandboxPlan",
    "SeccompState",
    "SpecFault",
    "TMPFS_SOURCE",
    "UidState",
    "Verdict",
    "WORKSPACE_PATH",
    "WRAPPER_BIN",
    "expected_mount_layout",
    "find_faults",
    "launcher_obligations",
    "mount_layout_for",
    "planned_host_sources",
    "planned_sandbox_paths",
    "plan_sandbox",
    "validate",
    "verify_environment",
]
