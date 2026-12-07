"""Deterministic, offline fixtures shared by the A04 test suite.

Everything here is synthetic: a fake clock, a counting capability-id factory,
fake attestors, a fake egress transport and two loopback mock servers
(:class:`MockProviderServer` for the provider side).  No test in this package
touches a real provider, a real credential or the public network.
"""

from __future__ import annotations

import base64
import http.client
import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Mapping

from agent_loop.broker import (
    Broker,
    BrokerPolicy,
    Capability,
    CapabilityIssuer,
    EgressResponse,
    ProviderCredential,
    RouteRule,
    StaticSecretProvider,
)
from agent_loop.isolation import (
    AllowedEgress,
    CanaryKind,
    CanarySet,
    CapabilityState,
    CgroupLimits,
    IsolationSpec,
    MountInfo,
    NamespaceState,
    NetworkState,
    SeccompState,
    UidState,
)

EPOCH = 1_700_000_000
BROKER_SOCKET = "/run/agent-loop/a04-broker.sock"


class FakeClock:
    """Injected epoch-second clock; never sleeps."""

    def __init__(self, now: int = EPOCH) -> None:
        self.now = now
        self._lock = threading.Lock()

    def __call__(self) -> int:
        with self._lock:
            return self.now

    def advance(self, seconds: int) -> None:
        with self._lock:
            self.now += seconds


class CountingIdFactory:
    """Deterministic capability ids matching the ``cap_<hex32>`` shape."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0

    def __call__(self) -> str:
        with self._lock:
            self._next += 1
            value = self._next
        return f"cap_{value:032x}"


# --------------------------------------------------------------------------
# Isolation fixtures
# --------------------------------------------------------------------------


def make_cgroup(**overrides: object) -> CgroupLimits:
    values: dict[str, object] = {
        "cpu_seconds": 60,
        "cpu_quota_percent": 100,
        "memory_bytes": 256 << 20,
        "pids_max": 64,
        "timeout_s": 120,
    }
    values.update(overrides)
    return CgroupLimits(**values)  # type: ignore[arg-type]


def make_egress(**overrides: object) -> AllowedEgress:
    values: dict[str, object] = {"broker_socket": BROKER_SOCKET}
    values.update(overrides)
    return AllowedEgress(**values)  # type: ignore[arg-type]


def make_spec(**overrides: object) -> IsolationSpec:
    values: dict[str, object] = {
        "worker_uid": 10001,
        "worker_gid": 10001,
        "broker_uid": 10002,
        "broker_gid": 10002,
        "seccomp_profile": "a04-minimal-v1",
        "scratch_bytes": 64 << 20,
        "cgroup": make_cgroup(),
        "allowed_egress": make_egress(),
    }
    values.update(overrides)
    return IsolationSpec(**values)  # type: ignore[arg-type]


class FakeAttestor:
    """Attestor with complete, spec-matching defaults and per-read failure injection."""

    def __init__(self, spec: IsolationSpec, **overrides: object) -> None:
        self._spec = spec
        self.uid = UidState(spec.worker_uid, spec.worker_gid)
        self.namespaces = NamespaceState(pid=True, mount=True, user=True, net=True, ipc=True)
        self.capabilities = CapabilityState(effective=frozenset(), bounding=frozenset())
        self.no_new_privs = True
        self.seccomp = SeccompState(mode="filter", profile_id=spec.seccomp_profile, active=True)
        mounts: list[MountInfo] = [
            MountInfo(source="tmpfs", target="/", fstype="tmpfs", readonly=True),
            MountInfo(source="/usr", target="/usr", fstype="none", readonly=True),
            MountInfo(source="/bin", target="/bin", fstype="none", readonly=True),
            MountInfo(source="tmpfs", target="/scratch", fstype="tmpfs", readonly=False),
            MountInfo(source=spec.allowed_egress.broker_socket, target=spec.allowed_egress.broker_socket, fstype="none", readonly=False),
        ]
        self.mounts = tuple(mounts)
        self.network = NetworkState(has_netns=True)
        self.failures: dict[str, Exception] = {}
        for key, value in overrides.items():
            setattr(self, key, value)

    def _guard(self, name: str) -> None:
        failure = self.failures.get(name)
        if failure is not None:
            raise failure

    def read_uid(self) -> UidState:
        self._guard("read_uid")
        return self.uid

    def read_namespaces(self) -> NamespaceState:
        self._guard("read_namespaces")
        return self.namespaces

    def read_capabilities(self) -> CapabilityState:
        self._guard("read_capabilities")
        return self.capabilities

    def read_no_new_privs(self) -> bool:
        self._guard("read_no_new_privs")
        return self.no_new_privs

    def read_seccomp(self) -> SeccompState:
        self._guard("read_seccomp")
        return self.seccomp

    def read_mounts(self) -> tuple[MountInfo, ...]:
        self._guard("read_mounts")
        return self.mounts

    def read_network_state(self) -> NetworkState:
        self._guard("read_network_state")
        return self.network


# --------------------------------------------------------------------------
# Broker fixtures
# --------------------------------------------------------------------------


def make_policy(**overrides: object) -> BrokerPolicy:
    values: dict[str, object] = {
        "allowed_origins": frozenset({"https://provider.invalid"}),
        "allowed_routes": (
            RouteRule("POST", "/v1/chat/completions"),
            RouteRule("GET", "/v1/models"),
        ),
        "model_allowlist": frozenset({"a04-model"}),
        "max_requests_per_capability": 4,
        "max_request_bytes": 4096,
        "max_response_bytes": 8192,
        "request_timeout_s": 5,
    }
    values.update(overrides)
    return BrokerPolicy(**values)  # type: ignore[arg-type]


class FakeEgress:
    """Injected transport that records calls and returns a canned response."""

    def __init__(
        self,
        response: EgressResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self.response = response or EgressResponse(
            status=200,
            headers=(("content-type", "application/json"),),
            body=b'{"ok":true}',
        )
        self.error = error
        self.calls: list[dict[str, object]] = []
        self.closed = False

    def send(
        self,
        origin: str,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> EgressResponse:
        self.calls.append(
            {
                "origin": origin,
                "method": method,
                "path": path,
                "headers": dict(headers),
                "body": body,
            }
        )
        if self.error is not None:
            raise self.error
        return self.response


@dataclass
class BrokerHarness:
    broker: Broker
    issuer: CapabilityIssuer
    clock: FakeClock
    egress: FakeEgress
    key: str
    policy: BrokerPolicy
    origin: str


def make_harness(
    *,
    policy: BrokerPolicy | None = None,
    clock: FakeClock | None = None,
    key: str | None = None,
    egress: FakeEgress | None = None,
    response: EgressResponse | None = None,
    revoke_on_violation: bool = True,
) -> BrokerHarness:
    policy = policy or make_policy()
    clock = clock or FakeClock()
    canary = CanarySet.synthetic("a04-broker-harness")
    key = key if key is not None else canary.provider_key()
    origin = sorted(policy.allowed_origins)[0]
    transport = egress if egress is not None else FakeEgress(response=response)
    secrets = StaticSecretProvider({origin: ProviderCredential("Authorization", key)})
    issuer = CapabilityIssuer(policy, clock, id_factory=CountingIdFactory())
    broker = Broker(policy, issuer, secrets, transport, revoke_on_violation=revoke_on_violation)
    return BrokerHarness(
        broker=broker,
        issuer=issuer,
        clock=clock,
        egress=transport,
        key=key,
        policy=policy,
        origin=origin,
    )


def issue_capability(
    harness: BrokerHarness,
    *,
    role: str = "worker",
    task_id: str = "task-0042",
    session_id: str = "session-7",
    revision: str = "rev-1",
    ttl_s: int = 60,
) -> Capability:
    return harness.issuer.issue(role, task_id, session_id, revision, ttl_s)


def capability_payload(capability: Capability) -> dict[str, object]:
    return {
        "capability_id": capability.capability_id,
        "role": capability.role,
        "task_id": capability.task_id,
        "session_id": capability.session_id,
        "revision": capability.revision,
        "issued_at": capability.issued_at,
        "expires_at": capability.expires_at,
        "request_budget": capability.request_budget,
    }


def make_envelope(
    capability: Capability,
    *,
    origin: str,
    method: str,
    path: str,
    headers: Mapping[str, str] | None = None,
    body: bytes = b"",
) -> dict[str, object]:
    return {
        "capability": capability_payload(capability),
        "request": {
            "origin": origin,
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "body_b64": base64.b64encode(body).decode("ascii"),
        },
    }


# --------------------------------------------------------------------------
# Loopback mock provider (stdlib http.server only)
# --------------------------------------------------------------------------


class _ProviderHandler(BaseHTTPRequestHandler):
    server_version = "A04MockProvider/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        self._record(b"")
        if self.path == "/v1/models":
            self._json(200, {"object": "list", "data": [{"id": "a04-model"}]})
            return
        self._json(404, {"error": "unknown route"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)
        provider: MockProviderServer = self.server.provider  # type: ignore[attr-defined]
        if self.path == "/v1/chat/completions":
            try:
                model = json.loads(body.decode("utf-8")).get("model", "")
            except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                model = ""
            self._json(
                200,
                {
                    "id": "chatcmpl-a04",
                    "object": "chat.completion",
                    "model": model,
                    "choices": [
                        {"index": 0, "message": {"role": "assistant", "content": "mock-ok"}}
                    ],
                },
            )
            return
        if self.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.invalid/v1/chat/completions")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/v1/oversized":
            payload = b"x" * (provider.max_response_bytes + 4096)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/v1/echo-auth":
            self._json(200, {"authorization": self.headers.get("Authorization", "")})
            return
        if self.path == "/v1/echo-model":
            try:
                model = json.loads(body.decode("utf-8")).get("model", "")
            except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                model = ""
            self._json(200, {"model": model})
            return
        self._json(404, {"error": "unknown route"})

    # -- internals --------------------------------------------------------

    def _record(self, body: bytes) -> None:
        provider: MockProviderServer = self.server.provider  # type: ignore[attr-defined]
        provider.record_request(
            method=self.command,
            path=self.path,
            headers={name.lower(): value for name, value in self.headers.items()},
            body=body,
        )

    def _json(self, status: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "a04=should-not-reach-adapter")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class MockProviderServer:
    """Loopback mock model provider for the broker integration tests."""

    def __init__(self, *, max_response_bytes: int = 8192) -> None:
        self.max_response_bytes = max_response_bytes
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._requests: list[dict[str, object]] = []
        self._lock = threading.Lock()

    # -- lifecycle --------------------------------------------------------

    def start(self) -> "MockProviderServer":
        if self._server is not None:
            raise RuntimeError("mock provider is already running")
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProviderHandler)
        server.daemon_threads = True
        server.provider = self  # type: ignore[attr-defined]
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="a04-mock-provider",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)

    def __enter__(self) -> "MockProviderServer":
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

    # -- addressing / observation ----------------------------------------

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("mock provider is not running")
        return int(self._server.server_address[1])

    @property
    def origin(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def record_request(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> None:
        with self._lock:
            self._requests.append(
                {"method": method, "path": path, "headers": dict(headers), "body": body}
            )

    def requests(self) -> tuple[dict[str, object], ...]:
        with self._lock:
            return tuple(self._requests)

    def reset_requests(self) -> None:
        with self._lock:
            self._requests.clear()


def loopback_connection(host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    """Plain-HTTP connection factory for the loopback mock provider (test only)."""

    return http.client.HTTPConnection(host, port, timeout=timeout)


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------


def post_json(url: str, payload: object, *, timeout: float = 10.0) -> tuple[int, dict[str, object]]:
    """POST JSON to a loopback test server and return ``(status, decoded_body)``."""

    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = {}
        return int(exc.code), decoded


def canary_env_name() -> str:
    return CanarySet.synthetic("a04-canary-name").token(CanaryKind.ENV).name


__all__ = [
    "BROKER_SOCKET",
    "BrokerHarness",
    "CountingIdFactory",
    "EPOCH",
    "FakeAttestor",
    "FakeClock",
    "FakeEgress",
    "MockProviderServer",
    "canary_env_name",
    "capability_payload",
    "issue_capability",
    "loopback_connection",
    "make_cgroup",
    "make_egress",
    "make_envelope",
    "make_harness",
    "make_policy",
    "make_spec",
    "post_json",
]
