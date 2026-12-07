"""Sandbox specification, attestation, canary and mock-runner surface (A04).

The package is the *isolation* half of ADR-0001 D1:

* :mod:`agent_loop.isolation.spec` - frozen, validated isolation policy;
* :mod:`agent_loop.isolation.planner` - deterministic launcher plan, exact mount
  layout and explicit launcher obligations derived from that policy
  (descriptive, never executed here);
* :mod:`agent_loop.isolation.attestor` - runtime environment attestation
  (identity, namespaces, capabilities, seccomp, full mount layout, kernel
  resource limits, network reachability) with a fail-closed live attestor;
* :mod:`agent_loop.isolation.canary` - synthetic canaries and leak scanning;
* :mod:`agent_loop.isolation.mock_runner` - declarative negative-action runner.

Nothing in this package establishes, or claims to establish, a real hosted
runner or VM boundary.  That is BLOCKED; see ``README.md``.
"""

from __future__ import annotations

from .attestor import (
    AttestationIncomplete,
    CapabilityState,
    EnvironmentAttestor,
    ExpectedMount,
    Finding,
    HOST_SOCKET_PATHS,
    IsolationReport,
    LiveAttestor,
    MountInfo,
    NamespaceState,
    NetworkState,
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
    ExpectedMount as ExpectedMountPlan,
    LauncherObligation,
    MINIMAL_READONLY_BINDS,
    ROOT_PATH,
    SAFE_ENV,
    SCRATCH_TMP_PATH,
    SECCOMP_FD,
    SHELL_BINARIES,
    WORKSPACE_PATH,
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
    SCRATCH_PATH,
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
    "ENV_ALLOWLIST",
    "EnvironmentAttestor",
    "ExpectedMount",
    "ExpectedMountPlan",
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
    "REDACTION",
    "REQUIRED_CAPABILITIES_TO_DROP",
    "REQUIRED_NAMESPACES",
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
    "UidState",
    "Verdict",
    "WORKSPACE_PATH",
    "WRAPPER_BIN",
    "expected_mount_layout",
    "find_faults",
    "launcher_obligations",
    "plan_sandbox",
    "validate",
    "verify_environment",
]
