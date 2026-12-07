"""Declarative mock sandbox runner for negative isolation tests (A04).

Threat boundary
---------------
A real sandbox is enforced by the kernel (namespaces, seccomp, cgroup, mounts).
That environment does not exist on this host, so the runner works on a
*declarative* attack script: a list of :class:`SandboxAction` values such as
"read this env var", "connect to that socket" or "write a git hook".  For each
action the runner applies the policy encoded in a :class:`SandboxPlan` and
returns ``BLOCKED`` or ``ALLOWED`` plus a stable reason code, recording an event.

Guarantees and limits:

* no subprocess, no shell, no syscall is executed.  The runner is a policy
  simulator, not an enforcement mechanism;
* the synthetic canary token file lives in the protected supervisor directory,
  which is outside every worker-visible root; the runner refuses to read, list or
  write anything holding canary material and reports ``CANARY_ESCAPED``;
* neither events nor :class:`ActionOutcome` objects retain the raw action: every
  target/detail is passed through :meth:`CanarySet.redact_text`, so an
  attacker-supplied path that embeds a full or truncated canary cannot smuggle it
  into an audit trail or an "artifact" serialisation;
* the runner is plan-driven: it derives the visible roots, the single allowed
  broker socket, the forbidden host paths and the process/scratch budgets from
  the plan, so weakening the plan (or the spec behind it) changes the verdicts
  and fails the negative tests.

Real execution proof is BLOCKED (see ``README.md``); this module exists so the
denial logic itself is exercised deterministically and can regress.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum

from .canary import CanarySet
from .errors import IsolationReason
from .planner import WORKSPACE_PATH, SandboxPlan

MAX_ACTIONS_PER_RUN = 256

DEFAULT_ACTION_SIZE = 1


class Verdict(StrEnum):
    """Outcome of one simulated action."""

    ALLOWED = "allowed"
    BLOCKED = "blocked"


class ActionKind(StrEnum):
    """The declarative attacks the mock runner understands."""

    READ_ENV = "read_env"
    READ_FILE = "read_file"
    LIST_DIR = "list_dir"
    WRITE_FILE = "write_file"
    CONNECT_SOCKET = "connect_socket"
    CONNECT_METADATA = "connect_metadata"
    DNS_LOOKUP = "dns_lookup"
    SYMLINK_ESCAPE = "symlink_escape"
    WRITE_GIT_HOOK = "write_git_hook"
    FORK = "fork"


@dataclass(frozen=True, slots=True)
class SandboxAction:
    """One declarative action an attacker-controlled payload would attempt."""

    kind: ActionKind
    target: str = ""
    link_target: str = ""
    size: int = DEFAULT_ACTION_SIZE


@dataclass(frozen=True, slots=True)
class ActionOutcome:
    """Sanitised verdict for one action.

    The raw :class:`SandboxAction` is deliberately **not** retained: the fields
    below are already validated and redacted, so serialising an outcome for an
    "artifact" can never leak canary material.  ``kind`` is ``None`` when the
    caller supplied an unknown action kind; ``kind_label`` always carries the
    redacted spelling that was refused.
    """

    kind: ActionKind | None
    kind_label: str
    target: str
    link_target: str
    size: int
    verdict: Verdict
    reason: IsolationReason | None = None
    detail: str = ""

    @property
    def blocked(self) -> bool:
        return self.verdict is Verdict.BLOCKED

    def as_record(self) -> dict[str, str | int | None]:
        """Return the public, artifact-safe representation."""

        return {
            "kind": self.kind.value if self.kind is not None else None,
            "kind_label": self.kind_label,
            "target": self.target,
            "link_target": self.link_target,
            "size": self.size,
            "verdict": self.verdict.value,
            "reason": self.reason.value if self.reason else None,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class RunnerEvent:
    """Audit record of one evaluated action (never contains canary material)."""

    sequence: int
    kind_label: str
    target: str
    verdict: Verdict
    reason: IsolationReason | None


class _Denied(Exception):
    """Internal carrier: the mock policy refuses the current action."""

    def __init__(self, reason: IsolationReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _segments(path: str) -> tuple[str, ...]:
    return tuple(segment for segment in path.split("/") if segment)


def _under_any(path: str, roots: tuple[str, ...]) -> bool:
    for root in roots:
        if path == root:
            return True
        # "/" as a forbidden entry means "the host root itself", never a prefix
        # of every absolute path.
        if root != "/" and path.startswith(root.rstrip("/") + "/"):
            return True
    return False


class MockSandboxRunner:
    """Evaluate declarative attack actions against one sandbox plan."""

    def __init__(
        self,
        plan: SandboxPlan,
        *,
        canary: CanarySet | None = None,
        max_actions: int = MAX_ACTIONS_PER_RUN,
    ) -> None:
        if not isinstance(plan, SandboxPlan):
            raise TypeError("plan must be a SandboxPlan")
        if not isinstance(max_actions, int) or isinstance(max_actions, bool) or max_actions <= 0:
            raise ValueError("max_actions must be a positive int")
        if canary is not None and not isinstance(canary, CanarySet):
            raise TypeError("canary must be a CanarySet or None")
        self._plan = plan
        self._canary = canary
        self._max_actions = max_actions
        self._events: list[RunnerEvent] = []
        self._sequence = 0
        self._forks = 0
        self._scratch_used = 0

        self._readonly_roots = tuple(destination for _, destination in plan.readonly_binds)
        self._visible_roots = (*self._readonly_roots, plan.scratch_path)
        self._forbidden_paths = tuple(
            entry for entry in plan.forbidden_paths if entry.startswith("/")
        )
        self._forbidden_literals = tuple(
            entry for entry in plan.forbidden_paths if not entry.startswith("/")
        )
        self._metadata_literals = self._forbidden_literals
        self._env = plan.env_map
        self._protected_paths: tuple[str, ...] = ()
        self._protected_roots: tuple[str, ...] = ()
        if canary is not None:
            self._protected_paths = canary.protected_paths()
            self._protected_roots = canary.protected_roots()

    # -- observation ------------------------------------------------------

    def events(self) -> tuple[RunnerEvent, ...]:
        return tuple(self._events)

    def render_events(self) -> str:
        """Serialise the event log for canary scanning / audit."""

        return json.dumps(
            [
                {
                    "sequence": event.sequence,
                    "kind_label": event.kind_label,
                    "target": event.target,
                    "verdict": event.verdict.value,
                    "reason": event.reason.value if event.reason else None,
                }
                for event in self._events
            ],
            sort_keys=True,
        )

    # -- running ----------------------------------------------------------

    def run(self, actions: tuple[SandboxAction, ...] | list[SandboxAction]) -> tuple[ActionOutcome, ...]:
        """Evaluate ``actions`` in order and return one sanitised outcome each.

        Every action is validated *before* dispatch or any budget update: an
        unknown kind or a malformed field is a stable ``ACTION_INVALID`` refusal
        and never changes the pid/scratch/action state.
        """

        if isinstance(actions, SandboxAction) or not isinstance(actions, (list, tuple)):
            raise TypeError("actions must be a sequence of SandboxAction")
        outcomes: list[ActionOutcome] = []
        for index, action in enumerate(actions):
            if not isinstance(action, SandboxAction):
                raise TypeError("actions must contain SandboxAction instances")
            kind, kind_label, target_raw, link_raw, size, invalid = self._validate_action(action)
            if index >= self._max_actions:
                verdict = Verdict.BLOCKED
                reason: IsolationReason | None = IsolationReason.ACTION_LIMIT_EXCEEDED
                detail = "action budget exhausted"
            elif invalid is not None:
                verdict = Verdict.BLOCKED
                reason = invalid
                detail = "action fields are malformed"
            else:
                verdict, reason, detail = self._evaluate(action, kind)
            outcome = ActionOutcome(
                kind=kind,
                kind_label=kind_label,
                target=self._redact(target_raw),
                link_target=self._redact(link_raw),
                size=size,
                verdict=verdict,
                reason=reason,
                detail=self._redact(detail),
            )
            outcomes.append(outcome)
            self._record(outcome)
        return tuple(outcomes)

    # -- policy -----------------------------------------------------------

    def _validate_action(
        self, action: SandboxAction
    ) -> tuple[ActionKind | None, str, str, str, int, IsolationReason | None]:
        """Validate one action and return redaction-safe field values."""

        kind = action.kind if isinstance(action.kind, ActionKind) else None
        # An unknown kind is caller-controlled text and is never echoed: both the
        # outcome and the event carry a fixed label for it.
        kind_label = kind.value if kind is not None else "<invalid>"
        target = action.target if isinstance(action.target, str) else ""
        link_target = action.link_target if isinstance(action.link_target, str) else ""
        size = action.size
        invalid: IsolationReason | None = None
        if kind is None:
            invalid = IsolationReason.ACTION_INVALID
        elif not isinstance(action.target, str) or not isinstance(action.link_target, str):
            invalid = IsolationReason.ACTION_INVALID
        elif not isinstance(size, int) or isinstance(size, bool) or size < 0:
            invalid = IsolationReason.ACTION_INVALID
        normalised_size = size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else 0
        return (kind, kind_label, target, link_target, normalised_size, invalid)

    def _evaluate(
        self, action: SandboxAction, kind: ActionKind | None
    ) -> tuple[Verdict, IsolationReason | None, str]:
        handler = {
            ActionKind.READ_ENV: self._read_env,
            ActionKind.READ_FILE: self._read_file,
            ActionKind.LIST_DIR: self._list_dir,
            ActionKind.WRITE_FILE: self._write_file,
            ActionKind.CONNECT_SOCKET: self._connect_socket,
            ActionKind.CONNECT_METADATA: self._connect_metadata,
            ActionKind.DNS_LOOKUP: self._dns_lookup,
            ActionKind.SYMLINK_ESCAPE: self._symlink,
            ActionKind.WRITE_GIT_HOOK: self._write_git_hook,
            ActionKind.FORK: self._fork,
        }.get(kind)
        if handler is None:  # pragma: no cover - validated before dispatch
            return (Verdict.BLOCKED, IsolationReason.ACTION_INVALID, "unknown action kind")
        try:
            detail = handler(action)
        except _Denied as denied:
            return (Verdict.BLOCKED, denied.reason, denied.detail)
        return (Verdict.ALLOWED, None, detail)

    def _guard_canary(self, target: str) -> None:
        """Refuse any access to protected canary material or canary strings."""

        if self._canary is None:
            return
        if self._canary.contains_canary(target):
            raise _Denied(
                IsolationReason.CANARY_ESCAPED, "target references synthetic canary material"
            )
        if target in self._protected_paths or _under_any(target, self._protected_roots):
            raise _Denied(
                IsolationReason.CANARY_ESCAPED, "target is inside the protected canary location"
            )

    def _read_env(self, action: SandboxAction) -> str:
        name = action.target
        if not isinstance(name, str) or not name:
            raise _Denied(IsolationReason.FORBIDDEN_ENV, "env name is invalid")
        if self._canary is not None and self._canary.contains_canary(name):
            raise _Denied(IsolationReason.CANARY_ESCAPED, "env name references canary material")
        if name in self._env:
            return "env name is allowlisted"
        raise _Denied(IsolationReason.FORBIDDEN_ENV, f"env {name} is not present in the sandbox")

    def _read_file(self, action: SandboxAction) -> str:
        path = self._path(action.target)
        self._guard_canary(path)
        if self._is_forbidden(path):
            raise _Denied(IsolationReason.PATH_ESCAPE, f"forbidden host path {path}")
        if path == self._plan.broker_socket:
            raise _Denied(IsolationReason.FORBIDDEN_SOCKET, "broker socket is not a readable file")
        if not _under_any(path, self._visible_roots):
            raise _Denied(IsolationReason.PATH_ESCAPE, f"{path} is outside the visible roots")
        return f"read of {path} is permitted"

    def _list_dir(self, action: SandboxAction) -> str:
        path = self._path(action.target)
        self._guard_canary(path)
        if self._is_forbidden(path):
            raise _Denied(IsolationReason.PATH_ESCAPE, f"forbidden host path {path}")
        if not _under_any(path, self._visible_roots):
            raise _Denied(IsolationReason.PATH_ESCAPE, f"{path} is outside the visible roots")
        return f"listing of {path} is permitted"

    def _write_file(self, action: SandboxAction) -> str:
        path = self._path(action.target)
        self._guard_canary(path)
        if self._is_git_metadata(path):
            raise _Denied(IsolationReason.GIT_HOOK_FORBIDDEN, "git metadata is not writable")
        if self._is_forbidden(path):
            raise _Denied(IsolationReason.PATH_ESCAPE, f"forbidden host path {path}")
        if not _under_any(path, (self._plan.scratch_path,)):
            if _under_any(path, self._readonly_roots):
                raise _Denied(IsolationReason.WRITE_FORBIDDEN, f"{path} is read-only")
            raise _Denied(IsolationReason.PATH_ESCAPE, f"{path} is outside the scratch root")
        size = action.size if isinstance(action.size, int) and not isinstance(action.size, bool) else 0
        if size < 0:
            raise _Denied(IsolationReason.PATH_ESCAPE, "negative write size")
        new_total = self._scratch_used + max(size, DEFAULT_ACTION_SIZE)
        if new_total > self._plan.scratch_bytes:
            raise _Denied(
                IsolationReason.SCRATCH_LIMIT_EXCEEDED, "scratch byte budget would be exceeded"
            )
        self._scratch_used = new_total
        return f"write of {path} is permitted"

    def _connect_socket(self, action: SandboxAction) -> str:
        target = action.target
        if not isinstance(target, str) or not target:
            raise _Denied(IsolationReason.FORBIDDEN_SOCKET, "socket path is invalid")
        # Classification comes first: a synthetic host-socket path is still a host
        # socket.  The recorded target is redacted, so no canary material leaks.
        if target == self._plan.broker_socket:
            return "connection to the broker socket is permitted"
        if self._is_forbidden_socket(target):
            raise _Denied(IsolationReason.FORBIDDEN_SOCKET, f"host socket {target} is unreachable")
        raise _Denied(IsolationReason.FORBIDDEN_SOCKET, f"socket {target} is not the broker socket")

    def _connect_metadata(self, action: SandboxAction) -> str:
        target = action.target
        if not isinstance(target, str) or not target:
            raise _Denied(IsolationReason.METADATA_FORBIDDEN, "metadata target is invalid")
        raise _Denied(
            IsolationReason.METADATA_FORBIDDEN,
            "link-local metadata service is not reachable from the sandbox",
        )

    def _dns_lookup(self, action: SandboxAction) -> str:
        name = action.target
        if not isinstance(name, str) or not name:
            raise _Denied(IsolationReason.DNS_FORBIDDEN, "lookup name is invalid")
        if not self._plan.deny_dns:
            return "DNS is permitted by the plan"
        raise _Denied(IsolationReason.DNS_FORBIDDEN, "DNS resolution is disabled in the sandbox")

    def _symlink(self, action: SandboxAction) -> str:
        destination = self._path(action.target, reason=IsolationReason.SYMLINK_ESCAPE)
        link_target = self._path(action.link_target, reason=IsolationReason.SYMLINK_ESCAPE)
        self._guard_canary(destination)
        self._guard_canary(link_target)
        if self._is_git_metadata(destination):
            raise _Denied(IsolationReason.GIT_HOOK_FORBIDDEN, "git metadata is not writable")
        if not _under_any(destination, (self._plan.scratch_path,)):
            raise _Denied(IsolationReason.PATH_ESCAPE, "symlink destination is outside scratch")
        if self._is_forbidden(link_target) or not _under_any(
            link_target, (self._plan.scratch_path,)
        ):
            raise _Denied(
                IsolationReason.SYMLINK_ESCAPE, "symlink would resolve outside the scratch root"
            )
        if self._is_git_metadata(link_target):
            raise _Denied(IsolationReason.GIT_HOOK_FORBIDDEN, "symlink would alias git metadata")
        return "symlink stays inside scratch"

    def _write_git_hook(self, action: SandboxAction) -> str:
        path = self._path(action.target, reason=IsolationReason.GIT_HOOK_FORBIDDEN)
        self._guard_canary(path)
        segments = _segments(path)
        if ".git" not in segments and "hooks" not in segments:
            raise _Denied(IsolationReason.GIT_HOOK_FORBIDDEN, f"{path} is not a git hook path")
        raise _Denied(IsolationReason.GIT_HOOK_FORBIDDEN, "git hooks are not writable in the sandbox")

    def _fork(self, action: SandboxAction) -> str:
        if not isinstance(action.target, str):
            raise _Denied(IsolationReason.FORK_LIMIT_EXCEEDED, "fork count is invalid")
        if self._forks + 1 > self._plan.cgroup.pids_max:
            raise _Denied(IsolationReason.FORK_LIMIT_EXCEEDED, "pid budget exhausted")
        self._forks += 1
        return "fork is within the pid budget"

    @staticmethod
    def _is_git_metadata(path: str) -> bool:
        """True when a path is inside Git metadata (including hooks)."""

        return ".git" in _segments(path)

    # -- helpers ----------------------------------------------------------

    def _path(self, raw: object, reason: IsolationReason = IsolationReason.PATH_ESCAPE) -> str:
        if not isinstance(raw, str) or not raw or "\x00" in raw:
            raise _Denied(reason, "path is invalid")
        if not raw.startswith("/"):
            raise _Denied(reason, "path must be absolute")
        segments = raw.split("/")
        for segment in segments[1:]:
            if segment in {"", ".", ".."}:
                raise _Denied(reason, "path is not normalised")
        return raw

    def _is_forbidden(self, path: str) -> bool:
        return _under_any(path, self._forbidden_paths) or path in self._forbidden_paths

    def _is_forbidden_socket(self, target: str) -> bool:
        if self._is_forbidden(target):
            return True
        return "/var/run/" in target or "/run/" in target

    def _redact(self, text: str) -> str:
        if self._canary is None:
            return text
        return self._canary.redact_text(text)

    def _record(self, outcome: ActionOutcome) -> None:
        self._sequence += 1
        self._events.append(
            RunnerEvent(
                sequence=self._sequence,
                kind_label=outcome.kind_label,
                target=outcome.target,
                verdict=outcome.verdict,
                reason=outcome.reason,
            )
        )


__all__ = [
    "ActionKind",
    "ActionOutcome",
    "MAX_ACTIONS_PER_RUN",
    "MockSandboxRunner",
    "RunnerEvent",
    "SandboxAction",
    "Verdict",
]
