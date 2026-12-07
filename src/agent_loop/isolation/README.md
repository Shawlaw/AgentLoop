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
| `spec.py` | `IsolationSpec`, `CgroupLimits`, `AllowedEgress`, `SpecFault`, `find_faults()`, `validate()`, required constants | Frozen policy plus field-by-field fail-closed validation. |
| `planner.py` | `SandboxPlan`, `plan_sandbox(spec, command=None)`, `SECCOMP_FD`, `SAFE_ENV`, `ENV_ALLOWLIST`, `MINIMAL_READONLY_BINDS`, `WORKSPACE_PATH` | Deterministic, shell-free bubblewrap-style argv derivation. |
| `attestor.py` | `EnvironmentAttestor` Protocol, `verify_environment(attestor, spec)`, `IsolationReport`, `Finding`, `UidState`, `NamespaceState`, `CapabilityState`, `SeccompState`, `MountInfo`, `NetworkState`, `AttestationIncomplete`, `LiveAttestor` | Diff observed environment facts against the spec. |
| `canary.py` | `CanarySet`, `CanaryToken`, `CanaryHit`, `CanaryKind`, `scan_text`/`scan_bytes`/`assert_no_canary`/`redact_text` methods | High-entropy synthetic leak detection. |
| `mock_runner.py` | `MockSandboxRunner`, `SandboxAction`, `ActionKind`, `ActionOutcome`, `RunnerEvent`, `Verdict` | Declarative attack simulation for negative tests. |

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
- every required forbidden host path/endpoint is listed (`FORBIDDEN_MOUNT`).

`SandboxPlan` (derived only from a validated spec):

- argv starts with `bwrap` and contains `--unshare-all`, `--unshare-net`,
  `--new-session`, `--die-with-parent`, `--cap-drop ALL`, `--clearenv`,
  `--ro-bind` for a minimal read-only runtime, a size-limited `--tmpfs`
  scratch, `--proc`, `--dev`, `--chdir` into scratch, `--uid`/`--gid` from the
  spec and `--seccomp 3` (fd 3, documented launcher contract);
- environment is built from `SAFE_ENV` only; no host variable can be inherited;
- exactly one writable bind exists — the broker unix socket;
- payloads are argv sequences, never strings; a shell binary is refused;
- `render_command()` is display-only; nothing in this package executes argv.

`verify_environment` returns `ok=True` only when every observed fact matches and
no evidence was missing. Missing evidence is `ATTESTATION_INCOMPLETE` and a
non-ok report; `LiveAttestor` reports `ENVIRONMENT_UNVERIFIED` because in-band
self-report cannot prove a boundary.

The mock runner blocks canary env reads, `/proc` and host path reads, writes
outside scratch, host runtime socket connections, metadata access, DNS lookups,
symlinks leaving scratch, git hook writes, pid/scratch/action budget overruns;
it records events with all canary material redacted.

## What is actually verified vs BLOCKED

Verified here (deterministic, offline, `tests/a04`):

- specification validation (positive and per-invariant negative);
- plan derivation and plan/spec correspondence;
- attestation diffing (complete, each deviation, missing evidence);
- live attestor refusal (`ENVIRONMENT_UNVERIFIED`);
- canary generation, detection (with positive control) and redaction;
- declarative sandbox denial for every attack class in the test matrix;
- mutation checks: breaking the detector, the broker checks, the attestor or the
  plan makes the corresponding tests fail.

BLOCKED (not claimed, not simulatable here):

- real hosted runner, isolation VM, OCI image digest, kernel namespace/seccomp/
  cgroup enforcement, read-only root and mount isolation on a real host;
- proof of the broker/sandbox UID separation at runtime (`LiveIsolationAttestation = BLOCKED`);
- a protected supervisor attestor that reads host-side state.

Nothing in this package can be used to claim a real sandbox exists. The plan is
a description; the attestor refuses; the runner simulates. See
`.agent-local/evidence/A04-EVIDENCE.md`.
