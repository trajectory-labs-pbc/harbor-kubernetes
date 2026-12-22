"""A Kubernetes request survives a connection that fails; an exec is never repeated."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import struct
import threading
from collections.abc import Callable, Generator
from pathlib import Path
from typing import override

import pytest
from harbor.models.task.config import NetworkMode
from kubernetes import client as k8s_client
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.exceptions import MaxRetryError, ProtocolError, SSLError

from harbor_kubernetes.environment import KubernetesApis, KubernetesEnvironment
from harbor_kubernetes.network_policy import SESSION_ID_ANNOTATION
from harbor_kubernetes.testing import (
    NAMESPACE,
    POD,
    POLICY,
    FakeCluster,
    FakeExecStream,
    fake_environment,
    network_policy,
)


def _reset() -> ProtocolError:
    """What urllib3 raises for a POST whose connection the server reset."""
    return ProtocolError(
        "Connection aborted.", ConnectionResetError(104, "Connection reset by peer")
    )


def _failing(
    monkeypatch: pytest.MonkeyPatch,
    cluster: FakeCluster,
    method: str,
    *,
    landed: bool,
    times: int = 1,
    error: Callable[[], Exception] = _reset,
) -> list[str]:
    """Fail the first *times* calls of *method*, before or after the cluster acts.

    Returns the log of every call the environment made to *method*.
    """
    real: Callable[..., object] = getattr(cluster, method)
    calls: list[str] = []

    def call(*args: object, **kwargs: object) -> object:
        calls.append(method)
        if len(calls) > times:
            return real(*args, **kwargs)
        if landed:
            # An answer that is an error is lost with the connection too.
            with contextlib.suppress(k8s_client.ApiException):
                real(*args, **kwargs)
        raise error()

    monkeypatch.setattr(cluster, method, call)
    return calls


def _environment(tmp_path: Path, cluster: FakeCluster) -> KubernetesEnvironment:
    return fake_environment(KubernetesEnvironment, tmp_path, cluster)


@pytest.mark.parametrize("landed", [False, True], ids=["lost", "landed"])
@pytest.mark.parametrize(
    "method",
    [
        "create_namespaced_custom_object",
        "patch_namespaced_custom_object",
        "create_namespaced_pod",
        "read_namespaced_pod",
    ],
)
async def test_a_trial_starts_through_one_failed_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, landed: bool
) -> None:
    """The started trial has one pod, and its policy names that pod as owner."""
    cluster = FakeCluster()
    calls = _failing(monkeypatch, cluster, method, landed=landed)

    await _environment(tmp_path, cluster).start(False)

    assert len(calls) >= 2
    assert list(cluster.pods) == [POD]
    owners = cluster.policies[POLICY]["metadata"].get("ownerReferences")
    assert owners is not None
    metadata = cluster.pods[POD].metadata
    assert metadata is not None
    assert [owner["uid"] for owner in owners] == [metadata.uid]


@pytest.mark.parametrize("landed", [False, True], ids=["lost", "landed"])
@pytest.mark.parametrize(
    "method",
    [
        "create_namespaced_custom_object",
        "get_namespaced_custom_object",
        "replace_namespaced_custom_object",
    ],
)
async def test_a_phase_switch_survives_one_failed_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, landed: bool
) -> None:
    """A policy change between phases is repeated, whether or not it landed."""
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    calls = _failing(monkeypatch, cluster, method, landed=landed)

    await environment.set_network_policy(network_policy(NetworkMode.NO_NETWORK))

    assert len(calls) >= 2
    assert cluster.policies[POLICY]["spec"].get("egressDeny") == [
        {"toEntities": ["all"]}
    ]


@pytest.mark.parametrize("landed", [False, True], ids=["lost", "landed"])
@pytest.mark.parametrize(
    "method", ["delete_namespaced_pod", "delete_namespaced_custom_object"]
)
async def test_stop_removes_everything_through_one_failed_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, landed: bool
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    calls = _failing(monkeypatch, cluster, method, landed=landed)

    await environment.stop(delete=True)

    assert len(calls) == 2
    assert cluster.pods == {}
    assert cluster.policies == {}


async def test_a_leftover_pod_is_replaced_when_its_delete_and_the_next_create_land_unanswered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    await _environment(tmp_path, cluster).start(False)
    leftover = cluster.pods[POD]
    _failing(monkeypatch, cluster, "delete_namespaced_pod", landed=True)
    real = cluster.create_namespaced_pod
    creates: list[str] = []

    def create(namespace: str, body: k8s_client.V1Pod) -> k8s_client.V1Pod:
        creates.append(namespace)
        created = real(namespace, body)
        if len(creates) == 2:
            raise _reset()
        return created

    monkeypatch.setattr(cluster, "create_namespaced_pod", create)

    await _environment(tmp_path, cluster).start(False)

    # The leftover's 409, the create that landed unanswered, and its repeat's 409.
    assert len(creates) == 3
    assert cluster.pods[POD] is not leftover
    # The policy stands from the leftover's start to the new pod's.
    assert {"delete_policy", "collect_policy"}.isdisjoint(
        name for name, _ in cluster.calls
    )


async def test_a_pod_of_another_session_met_by_a_repeated_create_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The create never lands, and the repeat meets a pod of another session."""
    cluster = FakeCluster()
    other = k8s_client.V1Pod(
        metadata=k8s_client.V1ObjectMeta(
            name=POD, uid="other", annotations={SESSION_ID_ANNOTATION: "another"}
        )
    )

    def replaced_by_other() -> Exception:
        cluster.pods[POD] = other
        return _reset()

    _failing(
        monkeypatch,
        cluster,
        "create_namespaced_pod",
        landed=False,
        error=replaced_by_other,
    )

    with pytest.raises(RuntimeError, match="already exists for Harbor session"):
        await _environment(tmp_path, cluster).start(False)

    assert cluster.pods[POD] is other


async def test_a_repeated_pod_delete_spares_the_pod_that_took_the_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The replacement keeps running, and keeps its policy."""
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    other = k8s_client.V1Pod(metadata=k8s_client.V1ObjectMeta(name=POD, uid="other"))

    def replaced() -> Exception:
        cluster.pods[POD] = other
        return _reset()

    _failing(monkeypatch, cluster, "delete_namespaced_pod", landed=True, error=replaced)

    await environment.stop(delete=True)

    assert cluster.pods[POD] is other
    assert POLICY in cluster.policies


async def test_a_repeated_policy_delete_spares_the_policy_that_took_the_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    policy = cluster.policies[POLICY]

    def replaced() -> Exception:
        cluster.policies[POLICY] = policy
        cluster.policy_uids[POLICY] = "other"
        return _reset()

    _failing(
        monkeypatch,
        cluster,
        "delete_namespaced_custom_object",
        landed=True,
        error=replaced,
    )

    await environment.stop(delete=True)

    assert cluster.policies == {POLICY: policy}


async def test_a_repeated_owner_patch_is_refused_on_the_policy_that_took_the_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    owners: list[object] = []

    def replaced() -> Exception:
        policy = cluster.policies[POLICY]
        owners.extend(policy["metadata"].pop("ownerReferences", []))
        cluster.policy_uids[POLICY] = "other"
        return _reset()

    _failing(
        monkeypatch,
        cluster,
        "patch_namespaced_custom_object",
        landed=True,
        error=replaced,
    )

    with pytest.raises(k8s_client.ApiException) as refused:
        await _environment(tmp_path, cluster).start(False)

    assert refused.value.status == 422
    assert len(owners) == 1
    assert "ownerReferences" not in cluster.policies[POLICY]["metadata"]


class _HeldCreate:
    """Holds the *attempt*-th pod create on its worker thread until ``release`` is set."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, cluster: FakeCluster, *, attempt: int
    ) -> None:
        self.entered: threading.Event = threading.Event()
        self.release: threading.Event = threading.Event()
        self.creates: int = 0
        real = cluster.create_namespaced_pod

        def create(namespace: str, body: k8s_client.V1Pod) -> k8s_client.V1Pod:
            self.creates += 1
            if self.creates < attempt:
                raise _reset()
            self.entered.set()
            assert self.release.wait(timeout=10)
            return real(namespace, body)

        monkeypatch.setattr(cluster, "create_namespaced_pod", create)

    async def cancel_start(self, environment: KubernetesEnvironment) -> None:
        """Cancel ``start`` while the create is held."""
        starting = asyncio.create_task(environment.start(False))
        assert await asyncio.to_thread(self.entered.wait, 10)
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting


@pytest.mark.parametrize("attempt", [1, 2], ids=["first", "repeat"])
async def test_stop_waits_for_a_pod_create_that_a_cancellation_left_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attempt: int
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    held = _HeldCreate(monkeypatch, cluster, attempt=attempt)
    await held.cancel_start(environment)

    stopping = asyncio.create_task(environment.stop(delete=True))
    await asyncio.sleep(0.05)
    assert POLICY in cluster.policies
    held.release.set()
    await stopping

    assert held.creates == attempt
    assert cluster.calls[-2:] == [("delete_pod", POD), ("delete_policy", POLICY)]
    assert cluster.pods == {}


async def test_stop_keeps_the_policy_when_a_pod_create_does_not_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    environment.POD_DELETE_TIMEOUT_SEC = 0.05
    held = _HeldCreate(monkeypatch, cluster, attempt=1)
    await held.cancel_start(environment)

    try:
        with pytest.raises(RuntimeError, match="is left in place"):
            await environment.stop(delete=True)
        assert POLICY in cluster.policies
    finally:
        held.release.set()


async def test_no_attempt_starts_after_a_cancellation_between_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    environment.API_RETRY_BACKOFF_SEC = 0.05
    calls = _failing(
        monkeypatch, cluster, "create_namespaced_pod", landed=False, times=3
    )
    starting = asyncio.create_task(environment.start(False))
    while not calls:
        await asyncio.sleep(0.001)
    await asyncio.sleep(0.01)
    starting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await starting

    await asyncio.sleep(0.2)

    assert len(calls) == 1


async def test_the_wait_between_attempts_doubles_from_one_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    environment.API_RETRY_BACKOFF_SEC = KubernetesEnvironment.API_RETRY_BACKOFF_SEC
    _failing(
        monkeypatch,
        cluster,
        "create_namespaced_custom_object",
        landed=False,
        times=2,
    )
    waits: list[float] = []

    async def record(delay: float) -> None:
        waits.append(delay)

    monkeypatch.setattr("harbor_kubernetes.environment.asyncio.sleep", record)

    await environment.start(False)

    assert waits == [1.0, 2.0]


async def test_a_connection_that_keeps_failing_raises_after_the_last_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    attempts = environment.API_REQUEST_ATTEMPTS
    calls = _failing(
        monkeypatch,
        cluster,
        "create_namespaced_custom_object",
        landed=False,
        times=attempts,
    )

    with (
        caplog.at_level(logging.WARNING),
        pytest.raises(ProtocolError, match="Connection aborted"),
    ):
        await environment.set_network_policy(network_policy(NetworkMode.NO_NETWORK))

    assert len(calls) == attempts == 3
    assert caplog.text.count("Kubernetes API connection failed") == attempts - 1


@pytest.mark.parametrize(
    "error",
    [
        lambda: k8s_client.ApiException(status=500, reason="InternalError"),
        lambda: MaxRetryError(
            HTTPSConnectionPool("kubernetes.default.svc"),
            "/",
            SSLError("certificate verify failed"),
        ),
    ],
    ids=["an-answer", "tls"],
)
async def test_an_answer_or_a_tls_error_is_raised_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Callable[[], Exception]
) -> None:
    cluster = FakeCluster()
    calls = _failing(
        monkeypatch,
        cluster,
        "create_namespaced_custom_object",
        landed=False,
        error=error,
    )

    with pytest.raises((k8s_client.ApiException, MaxRetryError)):
        await _environment(tmp_path, cluster).set_network_policy(
            network_policy(NetworkMode.NO_NETWORK)
        )

    assert len(calls) == 1


class _ResetStream(FakeExecStream):
    @override
    def update(self, timeout: float | None = 0) -> None:
        raise ConnectionResetError(104, "Connection reset by peer")


class _CodexStreamReset(FakeCluster):
    """A cluster that resets the stream of every exec that runs codex."""

    codex_runs: int = 0

    @override
    def open_exec(
        self, pod: str, namespace: str, command: list[str], stdin: bool
    ) -> FakeExecStream:
        if "codex" not in command[-1]:
            return super().open_exec(pod, namespace, command, stdin)
        self.codex_runs += 1
        return _ResetStream(command, None)


async def test_a_command_whose_exec_stream_is_reset_is_not_run_again(
    tmp_path: Path,
) -> None:
    """The reset is raised: the command may have run."""
    cluster = _CodexStreamReset()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)

    with pytest.raises(ConnectionResetError):
        await environment.exec("codex exec", timeout_sec=60)

    assert cluster.codex_runs == 1


@contextlib.contextmanager
def _api_server(*, resets: int) -> Generator[tuple[str, list[str]]]:
    """Serve HTTP on loopback; reset the first *resets* requests after reading them."""
    requests: list[str] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return  # the test closed the listener
            with connection:
                received = b""
                while b"\r\n\r\n" not in received:
                    received += connection.recv(65536)
                head, _, body = received.partition(b"\r\n\r\n")
                length = next(
                    int(line.split(b":")[1])
                    for line in head.split(b"\r\n")
                    if line.lower().startswith(b"content-length:")
                )
                while len(body) < length:
                    body += connection.recv(65536)
                requests.append(head.split(b" ")[0].decode())
                if len(requests) <= resets:
                    # A zero linger makes close send RST instead of FIN.
                    connection.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                    continue
                answer = json.dumps(
                    {"kind": "CiliumNetworkPolicy", "metadata": {"uid": "policy-1"}}
                ).encode()
                connection.sendall(
                    b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
                    + b"Connection: close\r\n"
                    + f"Content-Length: {len(answer)}\r\n\r\n".encode()
                    + answer
                )

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", requests
    finally:
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()
        thread.join(timeout=5)


async def test_the_real_client_posts_again_after_the_server_resets_it(
    tmp_path: Path,
) -> None:
    """The Kubernetes client itself sends a POST once: the second one is the retry."""
    with _api_server(resets=1) as (host, requests):
        configuration = k8s_client.Configuration()
        configuration.host = host
        cluster = FakeCluster()
        fake = _environment(tmp_path, cluster)
        environment = KubernetesEnvironment(
            environment_dir=fake.environment_dir,
            environment_name=fake.environment_name,
            session_id=fake.session_id,
            trial_paths=fake.trial_paths,
            task_env_config=fake.task_env_config,
            namespace=NAMESPACE,
            network_policy=network_policy(NetworkMode.ALLOWLIST),
            apis=KubernetesApis(
                cluster,
                k8s_client.CustomObjectsApi(k8s_client.ApiClient(configuration)),
                cluster.open_exec,
            ),
        )
        environment.API_RETRY_BACKOFF_SEC = 0.0

        await environment.start(False)

    assert requests[:2] == ["POST", "POST"]
