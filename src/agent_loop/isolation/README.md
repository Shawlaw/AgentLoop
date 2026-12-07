# `agent_loop.isolation` — isolation specification, attestation and canaries (A04)

This package implements the *isolation* half of ADR-0001 D1, restricted to what
can be built and proven on a Windows development host without a protected
runner, an isolation VM, an OCI runtime or owner authorization.

It provides three testable things:

1. a frozen, validated description of the boundary a launcher must establish;
2. a deterministic launcher plan derived from that description;
3. evidence machinery: an attestor protocol with a fail-closed live attestor, a
   synthetic canary harness and a declarative mock sandbox runner used by the
   negative test matrix.

## Modules and public API

| Module | Public surface | Purpose |
|---|---|---|
| `errors.py` | `IsolationReason`, `IsolationError` | Stable, non-secret reason codes for every refusal. |
| `spec.py` | `IsolationSpec`, `CgroupLimits`, `AllowedEgress`, `SpecFault`, `find_faults()`, `validate()`, required constants | Frozen policy plus field-by-field fail-closed validation, including malformed-field and forbidden-path conflict checks. |
| `planner.py` | `SandboxPlan`, `ExpectedMount`, `LauncherObligation`, `expected_mount_layout()`, `launcher_obligations()`, `plan_sandbox(spec, command=None)`, `SECCOMP_FD`, `SAFE_ENV` | Deterministic, shell-free bubblewrap-style argv, the exact mount layout and explicit launcher obligations. |
| `attestor.py` | `EnvironmentAttestor` Protocol, `verify_environment(attestor, spec)`, `IsolationReport`, `Finding`, `UidState`, `NamespaceState`, `CapabilityState`, `SeccompState`, `MountInfo`, `NetworkState`, `ResourceState`, `AttestationIncomplete`, `LiveAttestor` | Diff strictly typed observed facts against the spec. |
| `canary.py` | `CanarySet`, `CanaryToken`, `CanaryHit`, `CanaryKind`, `scan_text`/`scan_bytes`/`assert_no_canary`/`redact_text`/`protected_paths` | High-entropy synthetic leak detection and artefact redaction. |
| `mock_runner.py` | `MockSandboxRunner`, `SandboxAction`, `ActionKind`, `ActionOutcome`, `RunnerEvent`, `Verdict` | Declarative attack simulation; outcomes are already redacted. |

## Key invariants

`IsolationSpec` (all validated by `validate`, reported individually by
`find_faults`):

- `worker_uid`/`worker_gid` and `broker_uid`/`broker_gid` are all nonzero, in
  range and distinct per identity space (`UID_NOT_ISOLATED`);
- `namespaces` contains `pid`, `mount`, `user`, `net`, `ipc`
  (`NAMESPACE_MISSING`); unknown namespaces are refused (`SPEC_INVALID`);
- `no_new_privs` is true (`NO_NEW_PRIVS_MISSING`) and every required capability
  (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE`,
  `CAP_SETUID`, `CAP_SETGID`) is dropped (`CAPABILITY_PRESENT`);
- a concrete, pinned `seccomp_profile` id exists (`SECCOMP_MISSING`);
- the root is read-only (`ROOT_WRITABLE`);
- `scratch_bytes` and every cgroup field is present and within hard floors and
  ceilings (`RESOURCE_LIMIT_MISSING`);
- the only egress destination is a unix socket below `/run/agent-loop/`, DNS,
  IPv6 and metadata access are denied (`DNS_NOT_BLOCKED`, `EGRESS_NOT_BLOCKED`,
  `METADATA_REACHABLE`);
- every required forbidden host path/endpoint is listed (`FORBIDDEN_MOUNT`);
- malformed fields (non-`frozenset` `forbidden_paths`, non-string members) are a
  stable `SPEC_INVALID` refusal, never a Python exception, and forbidden
  ancestors/descendants of the broker socket or the scratch root are
  contradictions (`FORBIDDEN_MOUNT`).

`SandboxPlan` (derived only from a validated spec):

- argv starts with `bwrap` and contains `--unshare-all`, `--unshare-net`,
  `--new-session`, `--die-with-parent`, `--cap-drop ALL`, `--clearenv`,
  `--ro-bind` for a minimal read-only runtime, **`--tmpfs /` + `--remount-ro /`**
  for a read-only root, one `--size N --tmpfs /scratch` budget (there is no
  second unbounded `/tmp`; `HOME`/`TMPDIR` live inside scratch), `--proc`,
  `--dev`, `--chdir` into scratch, `--uid`/`--gid` from the spec and
  `--seccomp 3` (fd 3, documented launcher contract);
- `mount_layout` is the shared expected layout and matches argv one-to-one;
- cgroup, wall-clock timeout and privilege settings are emitted as explicit
  `LauncherObligation` records; `executable_argv()` refuses to return argv until
  every obligation is acknowledged;
- environment is built from `SAFE_ENV` only; no host variable can be inherited;
- exactly one writable bind exists — the broker unix socket;
- payloads are argv sequences, never strings; a shell binary is refused;
- `render_command()` is display-only; nothing in this package executes argv.

`verify_environment` returns `ok=True` only when every observed fact matches and
no evidence was missing. Each observation is strictly type-checked (a truthy
integer is not a boolean namespace flag, an omitted field is not "safe"), and
the checks cover: identity, namespaces, capabilities, `no_new_privs`, seccomp,
the **complete normalised mount layout** (sources/targets, forbidden
descendants, unexpected writable mounts, duplicate/missing targets, broker
socket identity), the **kernel resource limits** the launcher must set, and
network reachability including non-default routes. Missing evidence is
`ATTESTATION_INCOMPLETE` and a non-ok report; `LiveAttestor` reports
`ENVIRONMENT_UNVERIFIED` and can never produce `ok=True` because in-band
self-report cannot prove a boundary.

The mock runner blocks canary env reads, `/proc` and host path reads, writes
outside scratch, host runtime socket connections, metadata access, DNS lookups,
symlinks leaving scratch, git hook writes, pid/scratch/action budget overruns,
and any access to the protected canary token file (kept outside every
worker-visible root). Events and `ActionOutcome` records are redacted with full
and truncated-marker coverage; the raw action is not retained.

## What is actually verified vs BLOCKED

Verified here (deterministic, offline, `tests/a04`):

- specification validation (positive and per-invariant negative, including
  malformed fields and path conflicts);
- plan derivation, full mount layout and launcher obligations;
- attestation diffing (complete, each deviation, strict types, resource limits,
  network routes, missing evidence);
- live attestor refusal (`ENVIRONMENT_UNVERIFIED`, 8/8 reads);
- canary generation, detection (with positive control), truncated-marker
  detection and redaction;
- declarative sandbox denial for every attack class in the test matrix,
  including protected canary-file access;
- mutation checks: breaking the detector, the broker checks, the attestor or the
  plan makes the corresponding tests fail; the R2 regression tests fail against
  the R1 head.

BLOCKED (not claimed, not simulatable here):

- real hosted runner, isolation VM, OCI image digest, kernel namespace/seccomp/
  cgroup enforcement, read-only root and mount isolation on a real host;
- proof of the broker/sandbox UID separation at runtime (`LiveIsolationAttestation = BLOCKED`);
- a protected supervisor attestor that reads host-side state.

Nothing in this package can be used to claim a real sandbox exists. The plan is
a description; the attestor refuses; the runner simulates. See
`.agent-local/evidence/A04-EVIDENCE.md`.
