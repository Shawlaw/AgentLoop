"""Stable reason codes and the exception carrier for isolation checks (A04).

Threat boundary
---------------
Everything in this module is control-plane vocabulary.  A reason code is the
stable token a trusted supervisor records when a sandbox specification, an
environment attestation, a canary scan or a mocked sandbox action refuses to
proceed.  Codes are constants: they are never built from untrusted input, never
contain host paths taken from a payload, never contain secret material and
never contain model output.  Callers must fail closed - a check that cannot be
performed is reported with one of these reasons, never treated as success.

The values are part of the audit surface: changing one is an evidence-level
change even though the surrounding code may keep working.
"""

from __future__ import annotations

from enum import StrEnum


class IsolationReason(StrEnum):
    """Stable reason codes for isolation refusals.

    The first group mirrors the invariants of ``ADR-0001`` D1 (UID separation,
    namespace set, capability drop, ``no_new_privs``, seccomp, read-only root,
    forbidden mounts, blocked host sockets and blocked egress).  The second
    group covers the canary harness and the declarative mock sandbox runner used
    by the negative test matrix; those codes describe the attack that was
    denied, never a successful escape.
    """

    # -- specification shape (agent_loop.isolation.spec) ------------------
    SPEC_INVALID = "SPEC_INVALID"
    UID_NOT_ISOLATED = "UID_NOT_ISOLATED"
    NAMESPACE_MISSING = "NAMESPACE_MISSING"
    CAPABILITY_PRESENT = "CAPABILITY_PRESENT"
    NO_NEW_PRIVS_MISSING = "NO_NEW_PRIVS_MISSING"
    SECCOMP_MISSING = "SECCOMP_MISSING"
    ROOT_WRITABLE = "ROOT_WRITABLE"
    WRITABLE_MOUNT = "WRITABLE_MOUNT"
    FORBIDDEN_MOUNT = "FORBIDDEN_MOUNT"
    HOST_SOCKET_REACHABLE = "HOST_SOCKET_REACHABLE"
    EGRESS_NOT_BLOCKED = "EGRESS_NOT_BLOCKED"
    DNS_NOT_BLOCKED = "DNS_NOT_BLOCKED"
    METADATA_REACHABLE = "METADATA_REACHABLE"
    RESOURCE_LIMIT_MISSING = "RESOURCE_LIMIT_MISSING"

    # -- evidence / environment (agent_loop.isolation.attestor) -----------
    ATTESTATION_INCOMPLETE = "ATTESTATION_INCOMPLETE"
    ENVIRONMENT_UNVERIFIED = "ENVIRONMENT_UNVERIFIED"

    # -- synthetic canary harness (agent_loop.isolation.canary) -----------
    CANARY_ESCAPED = "CANARY_ESCAPED"

    # -- declarative mock sandbox runner (agent_loop.isolation.mock_runner)
    FORBIDDEN_ENV = "FORBIDDEN_ENV"
    PATH_ESCAPE = "PATH_ESCAPE"
    SYMLINK_ESCAPE = "SYMLINK_ESCAPE"
    FORBIDDEN_SOCKET = "FORBIDDEN_SOCKET"
    DNS_FORBIDDEN = "DNS_FORBIDDEN"
    METADATA_FORBIDDEN = "METADATA_FORBIDDEN"
    GIT_HOOK_FORBIDDEN = "GIT_HOOK_FORBIDDEN"
    FORK_LIMIT_EXCEEDED = "FORK_LIMIT_EXCEEDED"
    ACTION_LIMIT_EXCEEDED = "ACTION_LIMIT_EXCEEDED"
    ACTION_INVALID = "ACTION_INVALID"
    SCRATCH_LIMIT_EXCEEDED = "SCRATCH_LIMIT_EXCEEDED"
    WRITE_FORBIDDEN = "WRITE_FORBIDDEN"


class IsolationError(Exception):
    """Exception carrier for every isolation refusal.

    ``reason`` is one of the :class:`IsolationReason` members; ``detail`` is a
    short, deterministic, non-secret explanation.  ``detail`` may name a path,
    a capability or an env var name, but must never contain a credential value,
    a canary value or model output.
    """

    def __init__(self, reason: IsolationReason, detail: str = "") -> None:
        if not isinstance(reason, IsolationReason):
            raise TypeError("reason must be an IsolationReason")
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)

    def __str__(self) -> str:  # pragma: no cover - exercised through asserEqual
        return f"{self.reason.value}: {self.detail}" if self.detail else self.reason.value


__all__ = ["IsolationError", "IsolationReason"]
