"""Deterministic, offline fixtures shared by the A04 test suite.

Everything here is synthetic: fake clocks, a counting capability-id factory,
fake attestors/transports, and two loopback mock servers (provider and broker).
HTTP helpers are loopback-only with proxies and redirects disabled, so the run
is offline by construction and a target-validation regression cannot reach a
real host.
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Mapping

from agent_loop.broker import (
    Broker,
    BrokerPolicy,
    Capability,
    CapabilityIssuer,
    EgressConfig,
    EgressResponse,
    ProviderCredential,
    RouteRule,
    StaticSecretProvider,
)
from agent_loop.isolation import (
    AllowedEgress,
    CapabilityState,
    CanaryKind,
    CanarySet,
    CgroupLimits,
    ExpectedMount,
    IsolationSpec,
    MountInfo,
    NamespaceState,
    NetworkState,
    ResourceState,
    SeccompState,
    UidState,
    expected_mount_layout,
)

EPOCH = 1_700_000_000
BROKER_SOCKET = "/run/agent-loop/a04-broker.sock"

#: Deterministic, high-entropy synthetic credential used by every broker test.
SECRET = CanarySet.synthetic("a04-support-provider-key").provider_key()


class FakeClock:
    """Injected epoch-second clock with optional per-call advance hooks."""

    def __init__(self, now: int = EPOCH) -> None:
        self.now = now
        self._lock = threading.Lock()
        self._hooks: list[tuple[int, int]] = []  # (advance_on_call, seconds)
        self._calls = 0

    def __call__(self) -> int:
        with self._lock:
            self._calls += 1
            for call_number, seconds in self._hooks:
                if self._calls == call_number:
                    self.now += seconds
            return self.now

    def advance(self, seconds: int) -> None:
        with self._lock:
            self.now += seconds

    def advance_on_call(self, call_number: int, seconds: int) -> None:
        """Advance the clock when the Nth read happens (1-based)."""

        with self._lock:
            self._hooks.append((call_number, seconds))

    @property
    def calls(self) -> int:
        with self._lock:
            return self._calls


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


class CountingCorrelationFactory:
    """Deterministic non-authorizing correlation ids."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0

    def __call__(self) -> str:
        with self._lock:
            self._next += 1
            value = self._next
        return f"corr_{value:032x}"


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


def complete_mounts(spec: IsolationSpec) -> tuple[MountInfo, ...]:
    """Build the observed mount table that matches the plan's expected layout."""

    return tuple(
        MountInfo(
            source=mount.source,
            target=mount.target,
            fstype=mount.fstype,
            readonly=mount.readonly,
        )
        for mount in expected_mount_layout(spec)
    )


class FakeAttestor:
    """Attestor with complete, spec-matching defaults and per-read failure injection."""

    def __init__(self, spec: IsolationSpec, **overrides: object) -> None:
        self._spec = spec
        self.uid = UidState(spec.worker_uid, spec.worker_gid)
        self.namespaces = NamespaceState(pid=True, mount=True, user=True, net=True, ipc=True)
        self.capabilities = CapabilityState(effective=frozenset(), bounding=frozenset())
        self.no_new_privs = True
        self.seccomp = SeccompState(mode="filter", profile_id=spec.seccomp_profile, active=True)
        self.mounts = complete_mounts(spec)
        self.network = NetworkState(
            has_netns=True,
            routes=(),
            dns_resolvers=(),
            metadata_reachable=False,
            host_loopback_reachable=False,
        )
        self.resources = ResourceState(
            scratch_bytes=spec.scratch_bytes,
            cpu_seconds=spec.cgroup.cpu_seconds,
            cpu_quota_percent=spec.cgroup.cpu_quota_percent,
            memory_bytes=spec.cgroup.memory_bytes,
            pids_max=spec.cgroup.pids_max,
            timeout_s=spec.cgroup.timeout_s,
        )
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

    def read_resource_limits(self) -> ResourceState:
        self._guard("read_resource_limits")
        return self.resources


def expected_mounts(spec: IsolationSpec) -> tuple[ExpectedMount, ...]:
    return expected_mount_layout(spec)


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


def make_credential(secret: str = SECRET, *, scheme: str = "Bearer") -> ProviderCredential:
    return ProviderCredential(header_name="Authorization", secret=secret, scheme=scheme)


class FakeEgress:
    """Injected broker transport with a policy-derived config and recorded calls."""

    def __init__(
        self,
        policy: BrokerPolicy,
        response: EgressResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self.policy = policy
        self.response = response or EgressResponse(
            status=200,
            headers=(("content-type", "application/json"),),
            body=b'{"ok":true}',
        )
        self.error = error
        self.calls: list[dict[str, object]] = []

    def config(self) -> EgressConfig:
        return EgressConfig.from_policy(self.policy)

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
    credential: ProviderCredential
    policy: BrokerPolicy
    origin: str

    @property
    def key(self) -> str:
        return self.credential.secret


def make_harness(
    *,
    policy: BrokerPolicy | None = None,
    clock: FakeClock | None = None,
    credential: ProviderCredential | None = None,
    egress: FakeEgress | None = None,
    response: EgressResponse | None = None,
    max_events: int = 1024,
) -> BrokerHarness:
    policy = policy or make_policy()
    clock = clock or FakeClock()
    credential = credential or make_credential()
    origin = sorted(policy.allowed_origins)[0]
    transport = egress if egress is not None else FakeEgress(policy, response=response)
    secrets = StaticSecretProvider({origin: credential})
    issuer = CapabilityIssuer(
        policy,
        clock,
        id_factory=CountingIdFactory(),
        correlation_factory=CountingCorrelationFactory(),
    )
    broker = Broker(
        policy,
        issuer,
        secrets,
        transport,
        clock=clock,
        max_events=max_events,
    )
    return BrokerHarness(
        broker=broker,
        issuer=issuer,
        clock=clock,
        egress=transport,
        credential=credential,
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise urllib.error.HTTPError(req.full_url, code, "redirects are disabled", headers, fp)


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    )


def _loopback_url(url: str, expected_port: int) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise AssertionError("test HTTP client only talks to 127.0.0.1 fixtures")
    if parsed.port != expected_port:
        raise AssertionError("test HTTP client target port does not match the fixture")


def _read_response(response, status: int) -> tuple[int, dict[str, object]]:  # type: ignore[no-untyped-def]
    return status, json.loads(response.read().decode("utf-8"))


def post_raw(
    url: str,
    raw: bytes,
    *,
    expected_port: int,
    timeout: float = 10.0,
    content_type: str = "application/json",
) -> tuple[int, dict[str, object]]:
    """POST raw bytes to a loopback fixture with proxies and redirects disabled."""

    _loopback_url(url, expected_port)
    request = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers={"Content-Type": content_type},
    )
    try:
        with _loopback_opener().open(request, timeout=timeout) as response:
            return _read_response(response, int(response.status))
    except urllib.error.HTTPError as exc:
        decoded: dict[str, object] = {}
        try:
            decoded = json.loads(exc.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = {}
        return int(exc.code), decoded


def post_json(
    url: str,
    payload: object,
    *,
    expected_port: int,
    timeout: float = 10.0,
) -> tuple[int, dict[str, object]]:
    """POST JSON to a loopback fixture; reject any non-loopback target."""

    return post_raw(
        url,
        json.dumps(payload).encode("utf-8"),
        expected_port=expected_port,
        timeout=timeout,
    )


# --------------------------------------------------------------------------
# Loopback mock provider (stdlib http.server only)
# --------------------------------------------------------------------------


class _ProviderHandler(BaseHTTPRequestHandler):
    server_version = "A04MockProvider/1.0"
    protocol_version = "HTTP/1.1"
    timeout = 10

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        return

    def handle_error(self, request: object, client_address: object) -> None:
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
        if self.path == "/v1/echo-scheme-key":
            self._json(200, {"nested": {"list": ["prefix", self.headers.get("Authorization", "")]}})
            return
        if self.path == "/v1/echo-model":
            try:
                model = json.loads(body.decode("utf-8")).get("model", "")
            except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                model = ""
            self._json(200, {"model": model})
            return
        if self.path == "/v1/duplicate":
            data = b'{"model":"a04-model","model":"unapproved-model"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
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


def canary_env_name() -> str:
    return CanarySet.synthetic("a04-canary-name").token(CanaryKind.ENV).name


__all__ = [
    "BROKER_SOCKET",
    "BrokerHarness",
    "CountingCorrelationFactory",
    "CountingIdFactory",
    "EPOCH",
    "FakeAttestor",
    "FakeClock",
    "FakeEgress",
    "MockProviderServer",
    "SECRET",
    "canary_env_name",
    "capability_payload",
    "complete_mounts",
    "expected_mounts",
    "issue_capability",
    "make_cgroup",
    "make_credential",
    "make_egress",
    "make_envelope",
    "make_harness",
    "make_policy",
    "make_spec",
    "post_json",
    "post_raw",
]
