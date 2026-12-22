"""Exercise exec WebSocket deadlines against a real TCP peer."""

from __future__ import annotations

import base64
import hashlib
import io
import logging
import select
import socket
import threading
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import override

import pytest
from kubernetes import client as k8s_client
from kubernetes import config as k8s_config
from websocket import WebSocketProxyException, WebSocketTimeoutException, enableTrace

from harbor_kubernetes._kube_exec import bounded_websocket_call
from harbor_kubernetes.environment import KubernetesApis, KubernetesEnvironment
from harbor_kubernetes.testing import FakeCluster, fake_environment
from harbor_kubernetes.transport import collect_output, return_code

_DUMMY_AUTH = "websocket trace fixture"


@contextmanager
def _enabled_trace() -> Generator[io.StringIO]:
    output = io.StringIO()
    enableTrace(True, handler=logging.StreamHandler(output))
    try:
        yield output
    finally:
        enableTrace(False)


class _SocketEnvironment(KubernetesEnvironment):
    @override
    def _uses_kubeconfig(self) -> bool:
        return True

    def connect(self) -> KubernetesApis:
        return self._connect()


def _read_upgrade_request(peer: socket.socket) -> tuple[bytes, dict[bytes, bytes]]:
    with peer.makefile("rb") as wire:
        request = wire.readline()
        headers: dict[bytes, bytes] = {}
        for line in iter(wire.readline, b"\r\n"):
            assert line, "client closed before sending its upgrade request"
            name, _, value = line.partition(b":")
            headers[name.lower()] = value.strip()
    return request, headers


def _accept_upgrade(peer: socket.socket, key: bytes) -> None:
    accept = base64.b64encode(
        hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
    )
    peer.sendall(
        b"HTTP/1.1 101 Switching Protocols\r\n"
        + b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
        + b"Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n"
        + b"Sec-WebSocket-Accept: "
        + accept
        + b"\r\n\r\n"
    )


def _stall_peer(listener: socket.socket, stall: str) -> tuple[bytes, bytes | None]:
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(5)
        request, headers = _read_upgrade_request(peer)
        if stall.startswith("proxy-"):
            if stall == "proxy-rejected":
                peer.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        elif stall == "dribble":
            peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nX-Incomplete: ")
            # Send bytes faster than the socket timeout, without ending a header.
            for _ in range(100):
                readable, _, _ = select.select([peer], [], [], 0.03)
                if readable:
                    break
                peer.sendall(b"x")
        elif stall != "upgrade":
            _accept_upgrade(peer, headers[b"sec-websocket-key"])
            if stall == "frame":
                # A 128-byte binary frame with only the stdout channel byte sent.
                peer.sendall(b"\x82\x7e\x00\x80\x01")
        assert peer.recv(1) == b"", (
            "the client did not close the stalled TCP connection"
        )
    return request, headers.get(b"authorization")


@pytest.mark.parametrize(
    "stall", ["upgrade", "dribble", "idle", "frame", "proxy-stalled", "proxy-rejected"]
)
def test_websocket_timeout_closes_the_stalled_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stall: str
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        host = f"http://127.0.0.1:{listener.getsockname()[1]}"
        proxy = stall.startswith("proxy-")

        def local_config(
            *, client_configuration: k8s_client.Configuration, **_kwargs: object
        ) -> None:
            client_configuration.host = "http://trial-api.invalid" if proxy else host
            client_configuration.api_key["authorization"] = _DUMMY_AUTH
            if proxy:
                client_configuration.proxy = host

        monkeypatch.setattr(k8s_config, "load_kube_config", local_config)
        monkeypatch.setenv("no_proxy", "127.0.0.1")
        monkeypatch.setenv("NO_PROXY", "127.0.0.1")
        environment = fake_environment(_SocketEnvironment, tmp_path, FakeCluster())
        assert isinstance(environment, _SocketEnvironment)
        open_exec = environment.connect().open_exec_bounded
        assert open_exec is not None
        error = (
            WebSocketProxyException
            if stall == "proxy-rejected"
            else WebSocketTimeoutException
        )
        with ThreadPoolExecutor(max_workers=1) as executor, _enabled_trace() as trace:
            request = executor.submit(_stall_peer, listener, stall)
            began = time.monotonic()
            with pytest.raises(error):
                # Run the opener and read directly, not under an asyncio timeout.
                stream = open_exec(
                    "trial-pod", "example-ns", ["true"], False, attempt_timeout_sec=0.25
                )
                try:
                    assert stall in {"idle", "frame"}, (
                        "the peer did not finish the upgrade"
                    )
                    collect_output(stream)
                finally:
                    stream.close()
            assert time.monotonic() - began < 2
            line, authorization = request.result(timeout=2)
            assert _DUMMY_AUTH not in trace.getvalue()
            if proxy:
                assert line.startswith(b"CONNECT trial-api.invalid:80 ")
            else:
                assert line.startswith(
                    b"GET /api/v1/namespaces/example-ns/pods/trial-pod/exec?"
                )
                assert b"container=main" in line
                assert authorization == _DUMMY_AUTH.encode("ascii")


@pytest.mark.parametrize("dribble", [False, True], ids=["close", "partial-frame"])
def test_complete_websocket_frames_renew_the_read_timeout(
    monkeypatch: pytest.MonkeyPatch, dribble: bool
) -> None:
    ready = threading.Event()
    idle_timeout = 0.5
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")

    def send_frames(listener: socket.socket) -> None:
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(5)
            _, headers = _read_upgrade_request(peer)
            _accept_upgrade(peer, headers[b"sec-websocket-key"])
            assert ready.wait(5)
            for _ in range(5):
                time.sleep(0.15)
                peer.sendall(b"\x82\x04\x01out")
            if dribble:
                # Send parts of one frame faster than the interval, withhold the rest.
                peer.sendall(b"\x82\x7e\x00\x80\x01")
                for _ in range(30):
                    readable, _, _ = select.select([peer], [], [], 0.05)
                    if readable:
                        assert peer.recv(1) == b""
                        return
                    peer.sendall(b"x")
                pytest.fail("the client did not time out during a partial frame")
            else:
                status = b'\x03{"status":"Success"}'
                peer.sendall(bytes((0x82, len(status))) + status + b"\x88\x00")
                assert peer.recv(1), "the client did not reply to the close frame"

    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        ThreadPoolExecutor(max_workers=1) as executor,
    ):
        listener.settimeout(5)
        peer = executor.submit(send_frames, listener)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        stream = bounded_websocket_call(
            k8s_client.Configuration(), idle_timeout, "GET", url
        )
        output = io.BytesIO()
        try:
            ready.set()
            if dribble:
                with pytest.raises(WebSocketTimeoutException):
                    collect_output(stream, stdout_sink=output)
            else:
                assert collect_output(stream, stdout_sink=output) == (b"", b"")
                assert return_code(stream) == 0
        finally:
            stream.close()
        assert output.getvalue() == b"out" * 5
        peer.result(timeout=2)
