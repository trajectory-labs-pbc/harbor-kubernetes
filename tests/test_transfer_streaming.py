"""Failure behavior and the generated Kubernetes WebSocket request for streaming transfers."""

from __future__ import annotations

import errno
import json
import os
import socket
import tempfile
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, cast, final, override
from urllib.parse import parse_qs, urlsplit

import pytest
from kubernetes import client as k8s_client
from kubernetes.stream import ws_client
from websocket import ABNF

from harbor_kubernetes import environment as env_module
from harbor_kubernetes.environment import KubernetesApis, KubernetesEnvironment
from harbor_kubernetes.testing import FakeCluster, FakeExecStream, fake_environment
from harbor_kubernetes.transport import (
    KubernetesExecStreamClosedError,
    collect_output,
    return_code,
)


@final
class _TrackedStream(FakeExecStream):
    def __init__(self, *, status: int | None = 0, stderr: bytes = b"") -> None:
        super().__init__([], None)
        self._terminal_status = status
        self._terminal_stderr = stderr
        self.advertised: int | None = None
        self.closed = False
        self.drained_stdout = b""

    @override
    def update(self, timeout: float | None = 0) -> None:
        if not self.open:
            return
        if self.advertised is not None:
            assert len(self.stdin) == self.advertised
        self.status = self._terminal_status
        self.channels = {1: b"partial stdout\x00\xff", 2: self._terminal_stderr}
        self.open = False

    @override
    def read_stdout(self, timeout: float | None = None) -> bytes:
        data = super().read_stdout(timeout)
        self.drained_stdout += data
        return data

    @override
    def close(self) -> None:
        self.closed = True
        super().close()


@final
class _TransferPod(FakeCluster):
    def __init__(
        self, stream: _TrackedStream, *, on_open: Callable[[], None] | None = None
    ) -> None:
        super().__init__()
        self.stream = stream
        self.on_open = on_open

    @override
    def open_exec(
        self, pod: str, namespace: str, command: list[str], stdin: bool
    ) -> _TrackedStream:
        if stdin:
            self.stream.advertised = int(command[4])
        if self.on_open is not None:
            self.on_open()
        return self.stream


@pytest.fixture
def staging_files(monkeypatch: pytest.MonkeyPatch) -> list[tuple[IO[Any], int]]:
    real_temporary_file = cast(Callable[..., IO[Any]], tempfile.TemporaryFile)
    opened: list[tuple[IO[Any], int]] = []

    def track(*args: Any, **kwargs: Any) -> IO[Any]:
        handle = real_temporary_file(*args, **kwargs)
        # Hold a reference so garbage collection cannot hide a missing close.
        opened.append((handle, handle.fileno()))
        return handle

    monkeypatch.setattr(tempfile, "TemporaryFile", track)
    return opened


def _assert_staging_closed(opened: list[tuple[IO[Any], int]]) -> None:
    assert opened, "transfer did not allocate its on-disk staging file"
    for handle, fd in opened:
        assert handle.closed, f"staging descriptor {fd} leaked"
        with pytest.raises(OSError) as error:
            os.fstat(fd)
        assert error.value.errno == errno.EBADF


@pytest.mark.parametrize("directory", [False, True], ids=["file", "directory"])
async def test_streaming_upload_preserves_remote_write_failure(
    tmp_path: Path, directory: bool, staging_files: list[tuple[IO[Any], int]]
) -> None:
    payload = b"abc\x00\xff" * (32 * 1024)
    folder = tmp_path / "upload"
    folder.mkdir()
    file = folder / "payload"
    file.write_bytes(payload)
    stream = _TrackedStream(status=29, stderr=b"No space left on device: \xff\n")
    environment = fake_environment(
        KubernetesEnvironment, tmp_path, _TransferPod(stream)
    )
    source = folder if directory else file
    with pytest.raises(RuntimeError) as error:
        if directory:
            await environment.upload_dir(source, "/remote")
        else:
            await environment.upload_file(source, "/remote")

    assert str(error.value) == (
        f"Upload of {source} to {environment.pod_name}:/remote failed "
        "(exit 29): No space left on device: \ufffd"
    )
    assert stream.closed
    assert len(stream.stdin) == stream.advertised
    if directory:
        _assert_staging_closed(staging_files)
    else:
        assert stream.stdin == payload


@pytest.mark.parametrize("directory", [False, True], ids=["file", "directory"])
async def test_streaming_failed_download_discards_partial_stdout_and_closes_staging(
    tmp_path: Path, directory: bool, staging_files: list[tuple[IO[Any], int]]
) -> None:
    target = tmp_path / "existing"
    original = b"previous result\x00\xff\n"
    target.write_bytes(original)
    stream = _TrackedStream(status=31, stderr=b"remote read failure\n")
    environment = fake_environment(
        KubernetesEnvironment, tmp_path, _TransferPod(stream)
    )
    with pytest.raises(RuntimeError) as error:
        if directory:
            await environment.download_dir("/remote", tmp_path / "unextracted")
        else:
            await environment.download_file("/remote", target)

    assert str(error.value) == (
        f"Download of {environment.pod_name}:/remote failed (exit 31): remote read failure"
    )
    assert stream.drained_stdout == b"partial stdout\x00\xff" and stream.closed
    assert target.read_bytes() == original
    assert not (tmp_path / "unextracted").exists()
    _assert_staging_closed(staging_files)


async def test_streaming_dropped_download_raises_and_closes(tmp_path: Path) -> None:
    stream = _TrackedStream(status=None)
    environment = fake_environment(
        KubernetesEnvironment, tmp_path, _TransferPod(stream)
    )
    target = tmp_path / "must-not-exist"
    with pytest.raises(KubernetesExecStreamClosedError, match="exit status"):
        await environment.download_file("/remote", target)
    assert stream.closed
    assert not target.exists()


async def test_streaming_source_truncated_after_advertising_raises_and_closes(
    tmp_path: Path,
) -> None:
    source = tmp_path / "shrinking.bin"
    size = 2 * 64 * 1024 + 17
    source.write_bytes(b"s" * size)
    stream = _TrackedStream()

    def truncate_after_open() -> None:
        assert stream.advertised == size
        assert not stream.stdin
        with source.open("r+b") as file:
            file.truncate(64 * 1024)

    environment = fake_environment(
        KubernetesEnvironment,
        tmp_path,
        _TransferPod(stream, on_open=truncate_after_open),
    )
    with pytest.raises(
        (OSError, RuntimeError), match=r"(?i)short|truncat|expected.*bytes"
    ):
        await environment.upload_file(source, "/remote")
    assert len(stream.stdin) <= source.stat().st_size < size
    assert stream.closed


async def test_streaming_upload_preserves_readable_size_zero_source(
    tmp_path: Path, staging_files: list[tuple[IO[Any], int]]
) -> None:
    source = Path("/proc/version")
    if not source.is_file() or source.stat().st_size != 0:
        pytest.skip("requires Linux procfs with a size-zero /proc/version")
    expected = source.read_bytes()
    assert expected
    stream = _TrackedStream()
    environment = fake_environment(
        KubernetesEnvironment, tmp_path, _TransferPod(stream)
    )
    await environment.upload_file(source, "/remote")
    assert stream.advertised == len(expected)
    assert stream.stdin == expected and stream.closed
    _assert_staging_closed(staging_files)


@dataclass(frozen=True)
class _Frame:
    data: bytes


@final
class _LowLevelSocket:
    def __init__(self, reader: socket.socket, writer: socket.socket) -> None:
        self.sock = reader
        self.connected = True
        self._frames = deque(
            [
                (ABNF.OPCODE_BINARY, _Frame(b"\x01out\x00\xff")),
                (ABNF.OPCODE_BINARY, _Frame(b"\x02err\xfe")),
                (ABNF.OPCODE_BINARY, _Frame(b'\x03{"status":"Success"}')),
                (ABNF.OPCODE_CLOSE, _Frame(b"")),
            ]
        )
        writer.sendall(b"x" * len(self._frames))

    def recv_data_frame(self, control_frame: bool) -> tuple[int, _Frame]:
        assert control_frame
        assert self.sock.recv(1) == b"x"
        return self._frames.popleft()

    def close(self, **_kwargs: object) -> None:
        self.connected = False


class _ConnectedEnvironment(KubernetesEnvironment):
    def connect(self) -> KubernetesApis:
        return self._connect()


@pytest.fixture
def exec_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[ws_client.WSClient, str]]:
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text(
        json.dumps(
            {
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "opener-test",
                "clusters": [
                    {"name": "fake", "cluster": {"server": "https://fake.invalid"}}
                ],
                "contexts": [
                    {
                        "name": "opener-test",
                        "context": {"cluster": "fake", "user": "test"},
                    }
                ],
                "users": [{"name": "test", "user": {}}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(env_module, "KUBE_CONFIG_DEFAULT_LOCATION", str(kubeconfig))
    environment = fake_environment(_ConnectedEnvironment, tmp_path, FakeCluster())
    assert isinstance(environment, _ConnectedEnvironment)
    environment.kube_context = "opener-test"
    urls: list[str] = []
    reader, writer = socket.socketpair()
    with reader, writer:
        wire = _LowLevelSocket(reader, writer)

        def create_socket(
            configuration: k8s_client.Configuration, url: str, headers: object = None
        ) -> _LowLevelSocket:
            del configuration, headers
            urls.append(url)
            return wire

        # Keep the real generated request, WSClient and demultiplexing. Only the
        # socket that would connect to the API server is replaced.
        monkeypatch.setattr(ws_client, "create_websocket", create_socket)
        client = environment.connect().open_exec(
            "trial-pod", "example-ns", ["sh", "-c", "printf foo"], False
        )
        assert isinstance(client, ws_client.WSClient)
        try:
            [url] = urls
            yield client, url
        finally:
            client.close()


def test_exec_opener_does_not_capture_duplicate_frames(
    exec_socket: tuple[ws_client.WSClient, str],
) -> None:
    client, _ = exec_socket
    assert collect_output(client) == (b"out\x00\xff", b"err\xfe")
    assert return_code(client) == 0
    with pytest.raises(TypeError, match="not capture"):
        client.read_all()


def test_exec_opener_names_the_main_container(
    exec_socket: tuple[ws_client.WSClient, str],
) -> None:
    _, url = exec_socket
    request = urlsplit(url)
    assert request.path == "/api/v1/namespaces/example-ns/pods/trial-pod/exec"
    query = parse_qs(request.query)
    assert query["command"] == ["sh", "-c", "printf foo"]
    assert query.get("container") == ["main"]
