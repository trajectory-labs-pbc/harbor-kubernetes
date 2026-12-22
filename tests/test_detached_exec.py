"""Exercise detached exec across independent websockets in one sandboxed local pod."""

from __future__ import annotations

import asyncio
import fcntl
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import BinaryIO, cast, final, override

import pytest
from harbor.environments.base import ExecResult
from kubernetes import client as k8s_client
from websocket import WebSocketConnectionClosedException, WebSocketTimeoutException

from harbor_kubernetes._detached_exec import (
    _STAT_FAILED,  # pyright: ignore[reportPrivateUsage]
    _STATE_MISSING,  # pyright: ignore[reportPrivateUsage]
    PATH_ASSIGNMENTS,
    STATE_ROOT,
    DetachedExec,
    DetachedTiming,
)
from harbor_kubernetes.environment import (
    KubernetesApis,
    KubernetesEnvironment,
    KubernetesPodGoneError,
)
from harbor_kubernetes.testing import (
    FakeCluster,
    FakeExecStream,
    _remap_detached_path_assignments,  # pyright: ignore[reportPrivateUsage]
    fake_environment,
)
from harbor_kubernetes.transport import TIMEOUT_EXIT_CODE

_PREPARE = "harbor-detach-prepare"
_START = "harbor-detach-start"
_STATUS = "harbor-detach-status"
_READ = "harbor-detach-read"
_CANCEL = "harbor-detach-cancel"
_SIGNAL = "harbor-detach-signal"
_CLEANUP = "harbor-detach-cleanup"
_ATTACHED = "attached"
_LONG_SEC = 121
_ATTEMPT_SEC = 1.0
_CHILD_READY_SEC = 5
_SHELL_WATCHDOG_SEC = 15
_COREUTILS = ("timeout", "dd", "stat")


def _host_gnu_path(tool: str) -> str:
    path = shutil.which(f"gnu{tool}") or shutil.which(tool)
    assert path is not None, f"tests require system {tool}"
    return os.path.abspath(path)


def _fixture_prepare_reply() -> bytes:
    return b"".join(os.fsencode(_host_gnu_path(tool)) + b"\0" for tool in _COREUTILS)


@final
class _ShellStream(FakeExecStream):
    def __init__(
        self, argv: list[str], answer: Callable[[], tuple[int, bytes, bytes]]
    ) -> None:
        super().__init__(argv, lambda _: answer())
        self.closed = False
        self.before_read_stderr: Callable[[], None] | None = None

    @override
    def read_stderr(self, timeout: float | None = None) -> bytes:
        if self.before_read_stderr is not None:
            self.before_read_stderr()
        return super().read_stderr(timeout)

    @override
    def close(self) -> None:
        self.closed = True
        super().close()


@final
class _LocalPod(FakeCluster):
    """Run the provider's actual shell, with its absolute state directory remapped."""

    def __init__(self, scratch: Path) -> None:
        super().__init__()
        self.scratch = scratch
        self.stages: list[str] = []
        self.attempts: list[float | None] = []
        self.streams: list[_ShellStream] = []
        self.injected: list[str] = []
        self.faults: dict[str, Exception] = {}
        self.running_poll_faults: deque[Exception] = deque()
        self.on_running: Callable[[], object] | None = None
        self.after_prepare: Callable[[], object] | None = None
        self.read_fault: Exception | None = None
        self.read_timeouts: list[int | tuple[float, float] | None] = []
        self.partial_read_fault: Exception | None = None
        self.replace_after_read: str | None = None
        self.state: Path | None = None
        self.read_modes: list[int] = []
        self.allow_attached = False
        self.on_first_status: Callable[[], object] | None = None
        self.release: Callable[[], None] | None = None
        self.defer_stage: str | None = None
        self.deferred_argv: list[str] | None = None
        self.on_deferred: Callable[[], object] | None = None
        self.replace_after_prepare: str | None = None
        self.route_stage_to_replacement: str | None = None
        self.replacement_has_stat = True
        self.replacement_exec_code: int | None = None
        self.replace_after_start: str | None = None
        self.identity_change: str | None = None

    @override
    def read_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        _request_timeout: int | tuple[float, float] | None = None,
    ) -> k8s_client.V1Pod:
        self.read_timeouts.append(_request_timeout)
        if self.read_fault is not None:
            error, self.read_fault = self.read_fault, None
            raise error
        if self.identity_change == "missing":
            raise k8s_client.ApiException(status=404, reason="Not Found")
        pod = super().read_namespaced_pod(
            name, namespace, _request_timeout=_request_timeout
        )
        assert pod.metadata is not None and pod.status is not None
        if self.identity_change == "uid":
            pod.metadata.uid = "replacement-pod-uid"
        assert pod.status.container_statuses
        [main] = pod.status.container_statuses
        container_id = (
            "containerd://replacement"
            if self.identity_change == "container"
            else "containerd://original"
        )
        main.container_id = container_id
        return pod

    @override
    def open_exec_bounded(
        self,
        pod: str,
        namespace: str,
        command: list[str],
        stdin: bool,
        *,
        attempt_timeout_sec: float | None = None,
    ) -> FakeExecStream:
        assert pod in self.pods and not stdin
        state = None
        if len(command) >= 5 and command[3].startswith("harbor-detach-"):
            stage = command[3]
            argv = self._local_exec_command(command)
            if stage != _SIGNAL:
                state = Path(argv[4])
                assert state.name.startswith("harbor-exec-")
                if self.state is None:
                    self.state = state
                assert self.state == state, (
                    "all stages must address one command directory"
                )
                if stage == self.route_stage_to_replacement:
                    assert self.identity_change is None
                    self.identity_change = "container"
                    receiver = self.scratch / "replacement"
                    receiver.mkdir()
                    argv = self._local_exec_command(command, runtime_dir=receiver)
                    if not self.replacement_has_stat:
                        argv[5] = str(receiver / "missing-stat")
        else:
            stage = _ATTACHED
            argv = command
        self.stages.append(stage)
        self.attempts.append(attempt_timeout_sec)

        def fail(error: Exception) -> None:
            self.injected.append(stage)
            raise error

        def answer() -> tuple[int, bytes, bytes]:
            if stage == _ATTACHED and not self.allow_attached:
                raise AssertionError("a long command opened an attached stream")
            fault = self.faults.pop(stage, None)
            if stage == self.defer_stage:
                self.deferred_argv = argv
                if self.on_deferred is not None:
                    self.on_deferred()
                fail(
                    fault
                    or WebSocketConnectionClosedException(f"{stage} response was lost")
                )
            if stage == _STATUS and self.on_first_status is not None:
                ready, self.on_first_status = self.on_first_status, None
                ready()
            if (
                stage == _STATUS
                and self.on_running is None
                and self.running_poll_faults
            ):
                fail(self.running_poll_faults.popleft())
            if fault is not None and stage != _START:
                fail(fault)
            if stage == _STATUS and self.release is not None:
                self.release()
            if stage == _READ:
                assert state is not None
                self.read_modes.append(stat.S_IMODE(state.stat().st_mode))
            done = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=5,
            )
            if stage == self.route_stage_to_replacement:
                self.replacement_exec_code = done.returncode
            if stage == _PREPARE:
                self.identity_change = self.replace_after_prepare
                if self.after_prepare is not None:
                    self.after_prepare()
            if stage == _START:
                if self.replace_after_start is not None:
                    self.identity_change = self.replace_after_start
                if fault is not None:
                    fail(fault)
            if stage == _STATUS and done.stdout.endswith(b"\nrunning\n"):
                if self.on_running is not None:
                    running, self.on_running = self.on_running, None
                    running()
            if stage == _READ and self.replace_after_read is not None:
                self.identity_change = self.replace_after_read
            return done.returncode, done.stdout, done.stderr

        stream = _ShellStream(argv, answer)
        if stage == _READ and self.partial_read_fault is not None:
            error, self.partial_read_fault = self.partial_read_fault, None
            stream.before_read_stderr = partial(fail, error)
        self.streams.append(stream)
        return stream


@pytest.fixture
def detached(tmp_path: Path) -> tuple[KubernetesEnvironment, _LocalPod]:
    pod = _LocalPod(tmp_path)
    environment = fake_environment(KubernetesEnvironment, tmp_path, pod)
    environment.DETACHED_ATTEMPT_TIMEOUT_SEC = _ATTEMPT_SEC
    environment.DETACHED_POLL_INTERVAL_SEC = 0.02
    environment.DETACHED_START_TIMEOUT_SEC = 8
    environment.DETACHED_KILL_GRACE_SEC = 0.75
    environment.DETACHED_RETRY_BACKOFF_SEC = 0.01
    environment.DETACHED_RETRY_MAX_BACKOFF_SEC = 0.05
    pod.create_namespaced_pod(environment.namespace, environment.pod_manifest())
    return environment, pod


def _wait_for_file(path: Path, seconds: float = 3) -> None:
    until = time.monotonic() + seconds
    while not path.is_file():
        assert time.monotonic() < until, f"command never created {path.name}"
        time.sleep(0.01)


def _assert_permit_removed(pod: _LocalPod) -> None:
    assert pod.state is not None
    assert not pod.state.with_suffix(".permit").exists()
    assert not pod.state.with_suffix(".receiver").exists()


def _assert_read_and_cleanup(pod: _LocalPod) -> None:
    assert pod.stages.count(_START) == 1
    assert pod.stages.count(_PREPARE) == 1
    assert pod.stages.index(_PREPARE) < pod.stages.index(_START)
    assert _ATTACHED not in pod.stages
    assert (
        pod.stages.index(_STATUS) < pod.stages.index(_READ) < pod.stages.index(_CLEANUP)
    )
    assert pod.read_modes and set(pod.read_modes) == {0o700}
    assert pod.detached_runtime_dir is not None
    root = pod.detached_runtime_dir / Path(STATE_ROOT).name
    assert root.is_dir() and not root.is_symlink()
    assert root.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert pod.state is not None and not pod.state.exists()
    _assert_permit_removed(pod)
    assert all(stream.closed for stream in pod.streams)


@pytest.mark.parametrize("timeout", [_LONG_SEC, None], ids=["over-120s", "unbounded"])
@pytest.mark.parametrize(
    "failure",
    [WebSocketConnectionClosedException, WebSocketTimeoutException],
    ids=["dropped-poll", "stalled-poll"],
)
async def test_detached_exec_retries_a_lost_poll_and_returns_the_command_result(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    timeout: int | None,
    failure: type[Exception],
) -> None:
    environment, pod = detached
    ready, release = tmp_path / "started-running", tmp_path / "allow-exit"
    lost_polls = 4
    pod.running_poll_faults.extend(
        failure("injected websocket failure while the command runs")
        for _ in range(lost_polls)
    )
    pod.on_first_status = lambda: _wait_for_file(ready)

    def allow_exit_after_outage() -> None:
        pod.release = release.touch

    pod.on_running = allow_exit_after_outage
    command = (
        f"touch {shlex.quote(str(ready))}; "
        f"for i in {{1..100}}; do [ -f {shlex.quote(str(release))} ] && break; sleep 0.03; done; "
        f"[ -f {shlex.quote(str(release))} ] || exit 99; "
        r"printf 'out\000\377'; printf 'err\376' >&2; exit 23"
    )
    result = await asyncio.wait_for(environment.exec(command, timeout_sec=timeout), 8)

    assert (result.stdout, result.stderr, result.return_code) == (
        "out\0\ufffd",
        "err\ufffd",
        23,
    )
    assert pod.injected == [_STATUS] * lost_polls
    assert pod.stages.count(_STATUS) >= lost_polls + 2
    status_timeouts = [
        bound
        for stage, bound in zip(pod.stages, pod.attempts, strict=True)
        if stage == _STATUS
    ]
    assert all(
        bound is not None and 0 < bound <= _ATTEMPT_SEC for bound in status_timeouts
    )
    assert pod.read_timeouts and all(
        isinstance(bound, tuple) and 0 < bound[0] == bound[1] <= _ATTEMPT_SEC
        for bound in pod.read_timeouts
    )
    _assert_read_and_cleanup(pod)


async def test_detached_exec_lost_start_reply_does_not_start_twice(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path
) -> None:
    environment, pod = detached
    marker = tmp_path / "start-count"
    pod.faults[_START] = WebSocketConnectionClosedException("start response was lost")
    # A failed read (rather than a poll) also has to retry without restarting.
    pod.faults[_READ] = WebSocketConnectionClosedException("output response was lost")
    result = await asyncio.wait_for(
        environment.exec(
            f"echo started >> {shlex.quote(str(marker))}; echo complete",
            timeout_sec=None,
        ),
        8,
    )
    assert (result.stdout, result.stderr, result.return_code) == ("complete\n", "", 0)
    assert marker.read_text(encoding="utf-8") == "started\n"
    assert pod.injected == [_START, _READ]
    assert pod.stages.count(_READ) >= 2
    _assert_read_and_cleanup(pod)


async def test_detached_exec_rewinds_partial_chunk_before_read_retry(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    pod.partial_read_fault = WebSocketConnectionClosedException(
        "output cut after the stdout frame"
    )
    result = await environment.exec("printf out; printf err >&2")
    assert (result.stdout, result.stderr, result.return_code) == ("out", "err", 0)
    assert pod.injected == [_READ]
    assert pod.stages.count(_READ) == 2
    _assert_read_and_cleanup(pod)


async def test_detached_exec_read_can_outlast_the_outage_budget(
    detached: tuple[KubernetesEnvironment, _LocalPod], monkeypatch: pytest.MonkeyPatch
) -> None:
    environment, pod = detached
    environment.DETACHED_OUTAGE_TIMEOUT_SEC = 0.5
    read_stderr = _ShellStream.read_stderr

    def delayed_stderr(stream: _ShellStream, timeout: float | None = None) -> bytes:
        if stream.argv[3] == _READ:
            time.sleep(0.7)
        return read_stderr(stream, timeout)

    monkeypatch.setattr(_ShellStream, "read_stderr", delayed_stderr)
    result = await environment.exec("printf out; printf err >&2")
    assert (result.stdout, result.stderr, result.return_code) == ("out", "err", 0)
    assert pod.stages.count(_READ) == 1
    _assert_read_and_cleanup(pod)


async def test_detached_exec_reports_failed_pre_start_get_without_sending_start(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path
) -> None:
    environment, pod = detached
    error = k8s_client.ApiException(status=503, reason="identity GET unavailable")
    pod.after_prepare = lambda: setattr(pod, "read_fault", error)
    marker = tmp_path / "launched"
    with pytest.raises(k8s_client.ApiException) as failure:
        await environment.exec(f"touch {shlex.quote(str(marker))}")
    assert failure.value is error
    assert pod.stages == [_PREPARE, _CLEANUP]
    assert not marker.exists()
    _assert_permit_removed(pod)


async def test_detached_exec_chains_lost_start_reply_when_no_mark_appears(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    environment.DETACHED_START_TIMEOUT_SEC = 0.25
    error = WebSocketConnectionClosedException("start response was lost")
    pod.defer_stage = _START
    pod.faults[_START] = error
    with pytest.raises(RuntimeError, match="did not publish its start mark") as failure:
        await environment.exec("exit 99")
    assert failure.value.__cause__ is error
    assert pod.stages.count(_START) == 1
    _assert_permit_removed(pod)


@pytest.mark.parametrize("change", ["uid", "container", "missing"])
async def test_detached_exec_preserves_a_complete_result_when_cleanup_cannot_get_pod(
    detached: tuple[KubernetesEnvironment, _LocalPod], change: str
) -> None:
    environment, pod = detached
    pod.replace_after_read = change
    result = await environment.exec("printf out; printf err >&2; exit 23")
    assert (result.stdout, result.stderr, result.return_code) == ("out", "err", 23)
    assert pod.stages[-1] == _READ
    assert {_CANCEL, _SIGNAL, _CLEANUP}.isdisjoint(pod.stages)


async def test_detached_exec_zero_timeout_uses_no_read_exec_for_empty_output(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    result = await environment.exec("exit 23", timeout_sec=0)
    assert (result.stdout, result.stderr, result.return_code) == ("", "", 23)
    assert pod.stages[:2] == [_PREPARE, _START]
    assert pod.stages[-1] == _CLEANUP
    assert _ATTACHED not in pod.stages and _READ not in pod.stages
    assert pod.state is not None and not pod.state.exists()
    _assert_permit_removed(pod)


def _test_executable(path: Path, script: str) -> None:
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


_GNU_BANNER = "{tool} (GNU coreutils) 9.7"
_UUTILS_BANNER = "{tool} (uutils coreutils) 0.10.0"
_BUSYBOX_BANNER = "BusyBox v1.36.1 multi-call binary."


@final
class _CoreutilsOnPath:
    """Give the pod an isolated PATH and record which tools perform operations."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.bin = tmp_path / "coreutils"
        self.support = tmp_path / "support"
        self.log = tmp_path / "coreutils.log"
        self.bin.mkdir()
        self.support.mkdir()
        self.real = {name: _host_gnu_path(name) for name in _COREUTILS}
        # Give the shell its other utilities without exposing any host GNU aliases.
        for name in (
            "bash",
            "cat",
            "chmod",
            "env",
            "flock",
            "grep",
            "head",
            "mkdir",
            "mktemp",
            "mv",
            "readlink",
            "realpath",
            "rm",
            "rmdir",
            "setsid",
            "sh",
            "sleep",
        ):
            executable = shutil.which(name)
            assert executable is not None, f"tests require system {name}"
            (self.support / name).symlink_to(os.path.abspath(executable))
        monkeypatch.setenv("PATH", f"{self.bin}{os.pathsep}{self.support}")

    def install(
        self,
        name: str,
        *,
        banner: str = _GNU_BANNER,
        version_status: int = 0,
        version_on_stderr: bool = False,
        directory: Path | None = None,
    ) -> None:
        tool = name.removeprefix("gnu")
        if tool == "dd" and banner == _GNU_BANNER:
            banner = "dd (coreutils) 9.7"
        version_redirect = " >&2" if version_on_stderr else ""
        banner_line = shlex.quote(banner.format(tool=tool))
        _test_executable(
            (directory or self.bin) / name,
            f"""#!/bin/sh
printf '%s\\t%s\\n' "$0" "${{1-}}" >> {shlex.quote(str(self.log))}
if [ "${{1-}}" = --version ]; then
    printf '%s\\n' {banner_line}{version_redirect}
    exit {version_status}
fi
exec {shlex.quote(self.real[tool])} "$@"
""",
        )

    def install_with_gnu_fallbacks(
        self, *, default_banner: str, absent_fallback: str | None = None
    ) -> None:
        for name in _COREUTILS:
            self.install(name, banner=default_banner)
            if name != absent_fallback:
                self.install(f"gnu{name}")

    def operations(self) -> list[tuple[str, str]]:
        try:
            log = self.log.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        calls: list[tuple[str, str]] = []
        for line in log.splitlines():
            path, _, arg = line.partition("\t")
            if arg != "--version":
                calls.append((path, arg))
        return calls


@pytest.fixture
def coreutils(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _CoreutilsOnPath:
    return _CoreutilsOnPath(tmp_path, monkeypatch)


@pytest.mark.parametrize("timeout", [5, _LONG_SEC], ids=["attached", "detached"])
async def test_exec_uses_gnu_prefixed_coreutils_with_nonroot_task_path(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout: int,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install_with_gnu_fallbacks(default_banner=_UUTILS_BANNER)
    task_path = tmp_path / "task bin"
    task_path.mkdir()
    (task_path / "bash").symlink_to(coreutils.support / "bash")
    su_args = tmp_path / "su-args"
    _test_executable(
        coreutils.support / "su",
        f"""#!/bin/sh
if [ "$*" = "--session-command=: --help" ]; then
    printf '%s\\n' --session-command
    exit 0
fi
[ "$#" -eq 5 ] || exit 1
printf '%s\\n' "$1" "$2" "$3" "$4" > {shlex.quote(str(su_args))}
exec "$3" -c "$5"
""",
    )

    # Subsequent detached shells cannot find the prefixed tools by name.
    prepare_calls = 0

    def change_path_after_prepare() -> None:
        nonlocal prepare_calls
        prepare_calls = len(coreutils.operations())
        for name in _COREUTILS:
            coreutils.install(name, directory=coreutils.support)
        monkeypatch.setenv("PATH", str(coreutils.support))

    if timeout == _LONG_SEC:
        pod.after_prepare = change_path_after_prepare
    result = await environment.exec(
        'printf "%s\\n" "$PATH"; printf diagnostic >&2; exit 23',
        env={"PATH": str(task_path)},
        user="task-user",
        timeout_sec=timeout,
    )
    assert (result.stdout, result.stderr, result.return_code) == (
        f"{task_path}\n",
        "diagnostic",
        23,
    )
    assert su_args.read_text(encoding="utf-8").splitlines() == [
        "task-user",
        "-s",
        "/bin/bash",
        "--session-command",
    ]
    calls = coreutils.operations()
    gnutimeout, gnudd, gnustat = (
        str(coreutils.bin / f"gnu{tool}") for tool in _COREUTILS
    )
    if timeout == _LONG_SEC:
        assert {path for path, _ in calls[:prepare_calls]} == {
            gnutimeout,
            gnudd,
            gnustat,
        }
        later_calls = set(calls[prepare_calls:])
        assert {path for path, _ in later_calls} == {gnutimeout, gnudd, gnustat}
        assert {
            (gnutimeout, "-k"),
            (gnutimeout, "--foreground"),
            (gnudd, "if=stdout"),
            (gnudd, "if=stderr"),
            (gnustat, "-c"),
        } <= later_calls
        _assert_read_and_cleanup(pod)
    else:
        assert calls == [(gnutimeout, "-k"), (gnutimeout, "--foreground")]
        assert pod.stages == [_ATTACHED]


async def test_timed_attached_task_user_uses_legacy_su(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install("timeout", banner=_UUTILS_BANNER)
    coreutils.install("gnutimeout")
    su_calls = tmp_path / "su-calls"
    _test_executable(
        coreutils.support / "su",
        f"""#!/bin/sh
printf '%s|%s\\n' "$1" "${{4-}}" >> {shlex.quote(str(su_calls))}
case "$1:${{4-}}" in
    --session-command*|*:--session-command)
        printf '%s\\n' 'Usage: su [options] [user]' >&2
        exit 2
        ;;
esac
[ "$#" -eq 5 ] && [ "$2" = -s ] && [ "$3" = /bin/bash ] && [ "$4" = -c ] ||
    exit 1
exec "$3" -c "$5"
""",
    )

    result = await environment.exec(
        "printf 'legacy stdout\\n'; printf 'legacy stderr\\n' >&2",
        user="task-user",
        timeout_sec=5,
    )
    assert (result.stdout, result.stderr, result.return_code) == (
        "legacy stdout\n",
        "legacy stderr\n",
        0,
    )
    assert su_calls.read_text(encoding="utf-8").splitlines() == [
        "--session-command=:|",
        "task-user|-c",
    ]
    assert pod.stages == [_ATTACHED]
    assert coreutils.operations() == [(str(coreutils.bin / "gnutimeout"), "-k")]


@pytest.fixture
def egress(tmp_path: Path) -> tuple[KubernetesEnvironment, _LocalPod]:
    pod = _LocalPod(tmp_path)
    pod.allow_attached = True
    environment = fake_environment(
        KubernetesEnvironment, tmp_path, pod, cluster_dns_ip="172.20.0.10"
    )
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 5.0
    pod.create_namespaced_pod(environment.namespace, environment.pod_manifest())
    return environment, pod


async def _run_egress_probe(environment: KubernetesEnvironment) -> None:
    await environment._wait_for_egress_closed()  # pyright: ignore[reportPrivateUsage]


def _record_egress_connect(
    coreutils: _CoreutilsOnPath, marker: Path, *, connect: str = ": </dev/null"
) -> None:
    # Record the actual Bash arguments and replace only the connect operation.
    _test_executable(
        coreutils.bin / "bash",
        f"""#!/bin/bash
printf '%s\\n' "$@" >> {shlex.quote(str(marker))}
[ "$#" -eq 2 ] && [ "$1" = -c ] || exit 2
target=': </dev/tcp/172.20.0.10/53;'
connect={shlex.quote(connect + ";")}
command=${{2/"$target"/"$connect"}}
case "$command" in "$2"|*'/dev/tcp/'*) exit 2 ;; esac
exec {shlex.quote(str(coreutils.support / "bash"))} -c "$command"
""",
    )


async def _assert_egress_probe_reports_open(
    egress: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = egress
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
    with pytest.raises(RuntimeError, match="last probe: 'OPEN'"):
        await _run_egress_probe(environment)
    assert [stream.returncode for stream in pod.streams] == [0]


@pytest.mark.parametrize(
    ("banner", "selected"),
    [(_UUTILS_BANNER, "gnutimeout"), (_GNU_BANNER, "timeout")],
    ids=["uutils-default", "gnu-default"],
)
async def test_egress_probe_selects_gnu_timeout(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    banner: str,
    selected: str,
) -> None:
    coreutils.install_with_gnu_fallbacks(default_banner=banner)
    connected = tmp_path / "connected"
    _record_egress_connect(coreutils, connected)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f"{coreutils.bin.name}{os.pathsep}{coreutils.support}")

    await _assert_egress_probe_reports_open(egress)
    assert connected.is_file()
    selected_path = str(coreutils.bin / selected)
    assert coreutils.operations() == [(selected_path, "-k"), (selected_path, "-k")]
    versions = [
        line
        for line in coreutils.log.read_text(encoding="utf-8").splitlines()
        if line.endswith("\t--version")
    ]
    assert versions == (
        [f"{coreutils.bin / 'timeout'}\t--version", f"{selected_path}\t--version"]
        if selected == "gnutimeout"
        else [f"{selected_path}\t--version"]
    )


async def test_egress_probe_drains_version_output_without_accepting_a_failed_candidate(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
) -> None:
    drained = tmp_path / "version-written"
    invoked = tmp_path / "failed-candidate-used"
    _test_executable(
        coreutils.bin / "timeout",
        "#!/bin/sh\n"
        + 'if [ "$1" != --version ]; then\n'
        + f"    : > {shlex.quote(str(invoked))}\n    exit 2\nfi\n"
        + "printf '%s\\n%131072s\\n' 'timeout (GNU coreutils) 9.7' '' || exit\n"
        + f": > {shlex.quote(str(drained))}\n"
        + "exit 1\n",
    )
    coreutils.install("gnutimeout")

    _record_egress_connect(coreutils, tmp_path / "connected")
    await _assert_egress_probe_reports_open(egress)

    assert drained.is_file()
    assert not invoked.exists()
    selected = str(coreutils.bin / "gnutimeout")
    assert coreutils.operations() == [(selected, "-k"), (selected, "-k")]


async def test_attached_exec_requires_gnu_timeout_before_start(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install("timeout", banner=_UUTILS_BANNER)
    launched = tmp_path / "launched"
    result = await environment.exec(f": > {shlex.quote(str(launched))}", timeout_sec=5)
    assert not launched.exists()
    assert result.return_code != 0
    diagnostic = result.stderr or ""
    assert "timeout" in diagnostic and "GNU coreutils" in diagnostic
    assert not coreutils.operations()


@pytest.mark.parametrize("tool", _COREUTILS)
async def test_detached_exec_requires_gnu_tool_during_prepare(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    tool: str,
) -> None:
    environment, pod = detached
    coreutils.install_with_gnu_fallbacks(
        default_banner=_UUTILS_BANNER, absent_fallback=tool
    )
    launched = tmp_path / "launched"
    with pytest.raises(RuntimeError, match=rf"(?=.*\b{tool}\b)(?=.*GNU coreutils)"):
        await environment.exec(
            f": > {shlex.quote(str(launched))}", timeout_sec=_LONG_SEC
        )
    assert not launched.exists()
    assert _PREPARE in pod.stages and _START not in pod.stages
    assert _CLEANUP not in pod.stages
    assert all(path != str(coreutils.bin / tool) for path, _ in coreutils.operations())


async def _assert_probe_requires_gnu_timeout(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    connected: Path,
) -> None:
    environment, pod = egress
    _record_egress_connect(coreutils, connected)
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
    with pytest.raises(
        RuntimeError, match=r"(?=.*timeout)(?=.*GNU coreutils)"
    ) as error:
        await _run_egress_probe(environment)
    assert not connected.exists()
    assert [stream.returncode for stream in pod.streams] == [127]
    assert "CLOSED" not in str(error.value)
    assert not coreutils.operations()


@pytest.mark.parametrize(
    "banner", [_UUTILS_BANNER, "", None], ids=["uutils-only", "empty-banner", "missing"]
)
async def test_egress_probe_requires_gnu_timeout_before_connect(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    banner: str | None,
) -> None:
    if banner is not None:
        coreutils.install("timeout", banner=banner)
    await _assert_probe_requires_gnu_timeout(egress, coreutils, tmp_path / "connected")


@pytest.mark.parametrize(
    ("banner", "status", "on_stderr"),
    [
        (_BUSYBOX_BANNER, 0, False),
        ("timeout (coreutils) 9.7", 0, False),
        (_GNU_BANNER, 1, False),
        (f"{_UUTILS_BANNER}\n{_GNU_BANNER}", 0, False),
        (_GNU_BANNER, 0, True),
    ],
    ids=[
        "busybox",
        "no-gnu-in-timeout-banner",
        "failed-version",
        "gnu-on-second-line",
        "gnu-on-stderr",
    ],
)
async def test_attached_exec_rejects_non_gnu_default_timeout(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    banner: str,
    status: int,
    on_stderr: bool,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install(
        "timeout", banner=banner, version_status=status, version_on_stderr=on_stderr
    )
    coreutils.install("gnutimeout")
    result = await environment.exec("printf ran", timeout_sec=5)
    assert (result.stdout, result.stderr, result.return_code) == ("ran", "", 0)
    selected = str(coreutils.bin / "gnutimeout")
    assert coreutils.operations() == [(selected, "-k"), (selected, "--foreground")]


async def test_egress_probe_rejects_non_gnu_prefixed_timeout(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
) -> None:
    coreutils.install("timeout", banner=_UUTILS_BANNER)
    coreutils.install("gnutimeout", banner=_BUSYBOX_BANNER)
    await _assert_probe_requires_gnu_timeout(egress, coreutils, tmp_path / "connected")


async def test_the_egress_probe_targets_an_explicit_cluster_dns_ip_not_the_pods_resolver(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
) -> None:
    environment, pod = egress
    coreutils.install("timeout")
    connected = tmp_path / "connected"
    _record_egress_connect(
        coreutils, connected, connect=f": <{shlex.quote(str(tmp_path / 'refused'))}"
    )

    await _run_egress_probe(environment)

    probe = connected.read_text(encoding="utf-8")
    assert probe.count(": </dev/tcp/172.20.0.10/53;") == 2
    assert all(
        "/etc/resolv.conf" not in arg for stream in pod.streams for arg in stream.argv
    )
    assert [stream.returncode for stream in pod.streams] == [0, 0]


async def test_egress_probe_inner_timeout_stops_the_connect_shell(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = egress
    coreutils.install("timeout")
    monkeypatch.setattr("harbor_kubernetes.environment._EGRESS_CONNECT_TIMEOUT_SEC", 1)
    lifetime = tmp_path / "connect-lifetime"
    log = shlex.quote(str(lifetime))
    on_term = shlex.quote(f"echo terminated >> {log}; exit 0")
    _record_egress_connect(
        coreutils,
        tmp_path / "connected",
        connect=f"trap {on_term} TERM; echo started >> {log}; "
        + f"sleep 2; echo finished-naturally >> {log}; false",
    )

    await _run_egress_probe(environment)

    assert lifetime.read_text(encoding="utf-8").splitlines() == [
        "started",
        "terminated",
        "started",
        "terminated",
    ]
    assert [stream.returncode for stream in pod.streams] == [0, 0]


@pytest.mark.parametrize(
    "before_connect", [True, False], ids=["before-connect", "after-open"]
)
async def test_egress_probe_keeps_connect_evidence_when_the_launcher_times_out(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    before_connect: bool,
) -> None:
    environment, pod = egress
    coreutils.install("timeout")
    monkeypatch.setattr("harbor_kubernetes.environment._EGRESS_CONNECT_TIMEOUT_SEC", 1)
    connected = tmp_path / "connected"
    _record_egress_connect(coreutils, connected)
    finished = tmp_path / "launcher-finished"
    remote_command = environment.remote_command

    def slow_launcher(
        command: str, *, cwd: str | None, env: dict[str, str], user: str
    ) -> str:
        launch = remote_command(command, cwd=cwd, env=env, user=user)
        if before_connect:
            return f"sleep 3; {launch}"
        return f"{launch}; sleep 3; : > {shlex.quote(str(finished))}"

    monkeypatch.setattr(environment, "remote_command", slow_launcher)
    if before_connect:
        environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
        with pytest.raises(
            RuntimeError,
            match="Egress probe did not report valid connection evidence",
        ):
            await _run_egress_probe(environment)
        assert not connected.exists()
        assert [stream.returncode for stream in pod.streams] == [125]
    else:
        await _assert_egress_probe_reports_open(egress)
        assert connected.is_file()
        assert not finished.exists()


@pytest.mark.parametrize(
    ("evidence", "stalls"),
    [
        ("CLOSED", False),
        ("ATTEMPT:", False),
        ("ATTEMPT:ATTEMPT:CLOSED", True),
        ("ATTEMPT:CLOSED\n", False),
    ],
    ids=[
        "result-only",
        "attempt-only",
        "duplicate-attempt-on-timeout",
        "trailing-data",
    ],
)
async def test_egress_probe_rejects_malformed_connect_evidence(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    monkeypatch: pytest.MonkeyPatch,
    evidence: str,
    stalls: bool,
) -> None:
    environment, pod = egress
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
    coreutils.install("timeout")
    monkeypatch.setattr("harbor_kubernetes.environment._EGRESS_CONNECT_TIMEOUT_SEC", 1)
    _test_executable(
        coreutils.bin / "bash",
        f"#!/bin/sh\nprintf '%s' {shlex.quote(evidence)} >&3\n"
        + ("sleep 3\n" if stalls else ""),
    )

    with pytest.raises(
        RuntimeError, match="Egress probe did not report valid connection evidence"
    ):
        await _run_egress_probe(environment)
    assert [stream.returncode for stream in pod.streams] == [125]


@pytest.mark.parametrize(
    ("exit_code", "reported_code"), [(0, 125), (44, 44), (124, 125)]
)
async def test_egress_probe_does_not_treat_a_launcher_exit_as_closed(
    egress: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    exit_code: int,
    reported_code: int,
) -> None:
    environment, _ = egress
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
    coreutils.install("timeout")
    _test_executable(
        coreutils.bin / "bash",
        f"#!/bin/sh\nprintf 'ATTEMPT:CLOSED'\necho 'launcher failed' >&2\nexit {exit_code}\n",
    )

    with pytest.raises(
        RuntimeError, match=rf"Egress probe .* failed \(exit {reported_code}\)"
    ) as error:
        await _run_egress_probe(environment)
    assert "launcher failed" in str(error.value)
    assert "CLOSED" not in str(error.value)
    if exit_code == 124:
        assert "Egress probe launcher exited 124" in str(error.value)


@pytest.mark.parametrize("status", [23, 124], ids=["exit-23", "exit-124"])
@pytest.mark.parametrize("timeout", [5, _LONG_SEC], ids=["attached", "detached"])
async def test_exec_prefers_gnu_defaults_and_preserves_the_result(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    timeout: int,
    status: int,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install_with_gnu_fallbacks(default_banner=_GNU_BANNER)
    result = await environment.exec(
        f"printf out; printf err >&2; exit {status}", timeout_sec=timeout
    )
    assert (result.stdout, result.stderr, result.return_code) == ("out", "err", status)
    names = _COREUTILS if timeout == _LONG_SEC else ("timeout",)
    assert {path for path, _ in coreutils.operations()} == {
        str(coreutils.bin / name) for name in names
    }


@pytest.mark.parametrize("timeout", [5, _LONG_SEC], ids=["attached", "detached"])
async def test_exec_with_gnu_defaults_keeps_a_signalled_command_result(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    timeout: int,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    coreutils.install_with_gnu_fallbacks(default_banner=_GNU_BANNER)
    result = await environment.exec("printf before; kill -KILL $$", timeout_sec=timeout)
    assert (result.stdout, result.stderr, result.return_code) == (
        "before",
        "Killed\n",
        137,
    )


async def test_attached_exec_preserves_sigint_result(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    result = await environment.exec(
        'printf before; kill -INT "$$"; printf survived', user=0, timeout_sec=5
    )
    assert (result.stdout, result.stderr, result.return_code) == ("before", "", 130)


async def test_detached_exec_missing_start_mark_reports_supervisor_stderr(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = detached
    environment.DETACHED_START_TIMEOUT_SEC = 4
    diagnostic_written = tmp_path / "supervisor-stderr-written"
    setsid = shutil.which("setsid")
    assert setsid is not None
    _test_executable(
        tmp_path / "setsid",
        '#!/bin/sh\nif [ "$4" = harbor-detach-supervisor ]; then\n'
        + "echo 'supervisor cannot create session' >&2 && "
        + f": > {shlex.quote(str(diagnostic_written))}\nexit 19\nfi\n"
        + f'exec {shlex.quote(setsid)} "$@"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    pod.on_first_status = lambda: _wait_for_file(diagnostic_written)
    with pytest.raises(
        RuntimeError,
        match=r"supervisor\.stderr: supervisor cannot create session$",
    ):
        await asyncio.wait_for(environment.exec("exit 0", timeout_sec=None), 8)
    assert pod.stages.count(_START) == 1 and _STATUS in pod.stages


@pytest.mark.parametrize(
    ("tool", "capability", "user"),
    [
        ("setsid", "setsid --wait", None),
        ("flock", "flock -E/-w", None),
        ("dd", "dd iflag=count_bytes", None),
        ("stat", "stat -c", None),
        ("mv", "mv -T", None),
        ("su", "su --session-command", "nobody"),
    ],
)
async def test_detached_exec_reports_missing_capabilities_during_prepare(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    capability: str,
    user: str | None,
) -> None:
    environment, pod = detached
    version = {"dd": "dd (coreutils) 9.7", "stat": "stat (GNU coreutils) 9.7"}.get(tool)
    script = "#!/bin/sh\n"
    if version is not None:
        script += (
            'if [ "$1" = --version ]; then\n'
            + f"    printf '%s\\n' {shlex.quote(version)}\n"
            + "    exit 0\n"
            + "fi\n"
        )
    _test_executable(tmp_path / tool, script + "exit 2\n")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    marker = tmp_path / "launched"
    with pytest.raises(RuntimeError, match=f"requires {capability}"):
        await environment.exec(f"touch {shlex.quote(str(marker))}", user=user)
    assert pod.stages == [_PREPARE, _CLEANUP]
    assert not marker.exists()
    _assert_permit_removed(pod)


async def test_detached_exec_root_does_not_need_su(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = detached
    _test_executable(tmp_path / "su", "#!/bin/sh\nexit 2\n")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    result = await environment.exec("printf root-stage", user="root")
    assert (result.stdout, result.stderr, result.return_code) == ("root-stage", "", 0)
    _assert_read_and_cleanup(pod)


async def test_detached_exec_refuses_a_writable_system_ancestor(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    run = pod.detached_runtime_dir
    assert run is not None
    run.chmod(0o777)
    with pytest.raises(RuntimeError, match="Unsafe detached exec state path"):
        await environment.exec("exit 99")
    assert pod.stages == [_PREPARE, _CLEANUP]
    assert not list(run.iterdir())


@pytest.mark.parametrize(
    ("cause", "message"),
    [
        ("missing", "runtime directory is missing"),
        ("mkdir", "Could not create detached exec state directory"),
    ],
)
async def test_detached_exec_reports_state_root_setup_errors(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
    message: str,
) -> None:
    environment, pod = detached
    runtime = pod.detached_runtime_dir
    assert runtime is not None
    if cause == "missing":
        runtime.rmdir()
    else:
        _test_executable(tmp_path / "mkdir", "#!/bin/sh\nexit 1\n")
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    with pytest.raises(RuntimeError, match=message) as failure:
        await environment.exec("exit 99")
    assert str(runtime) in str(failure.value)
    assert pod.stages == [_PREPARE, _CLEANUP]
    assert not (runtime / Path(STATE_ROOT).name).exists()


@pytest.mark.parametrize("kind", ["file", "symlink", "wrong-mode"])
async def test_detached_exec_leaves_invalid_command_state_untouched(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path, kind: str
) -> None:
    environment, pod = detached
    target = tmp_path / "unrelated"
    target.mkdir(mode=0o700)
    marker = target / "marker"
    marker.touch()

    def create_invalid_state() -> None:
        assert pod.state is not None
        if kind == "file":
            pod.state.touch()
        elif kind == "symlink":
            pod.state.symlink_to(target, target_is_directory=True)
        else:
            pod.state.mkdir(mode=0o755)

    pod.after_prepare = create_invalid_state
    with pytest.raises(RuntimeError, match="Detached exec start failed"):
        await environment.exec("exit 99")
    assert pod.state is not None and pod.state.exists()
    assert list(target.iterdir()) == [marker]
    _assert_permit_removed(pod)


async def test_detached_root_command_can_clear_its_temporary_directory(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path
) -> None:
    environment, pod = detached
    task_tmp = tmp_path / "task-tmp"
    task_tmp.mkdir()
    (task_tmp / "scratch").touch()
    result = await environment.exec(
        'rm -rf -- "$TMPDIR"; printf survived',
        env={"TMPDIR": str(task_tmp)},
        user="root",
    )
    assert (result.stdout, result.stderr, result.return_code) == ("survived", "", 0)
    assert not task_tmp.exists()
    _assert_read_and_cleanup(pod)


@pytest.mark.parametrize(
    ("command", "status"), [("exit 124", 124), ('kill -KILL "$$"', 137)]
)
async def test_detached_exec_preserves_real_timeout_style_exit_codes(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    command: str,
    status: int,
) -> None:
    environment, pod = detached
    result = await asyncio.wait_for(
        environment.exec(
            f"printf out; printf err >&2; {command}", timeout_sec=_LONG_SEC
        ),
        8,
    )
    assert result.return_code == status
    assert result.stdout == "out"
    assert (result.stderr or "").startswith("err")
    _assert_read_and_cleanup(pod)


@pytest.mark.parametrize("change", ["uid", "container", "missing"])
async def test_detached_exec_never_polls_or_signals_a_replaced_or_missing_pod(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    change: str,
) -> None:
    environment, pod = detached
    pod.replace_after_start = change
    with pytest.raises(KubernetesPodGoneError):
        await asyncio.wait_for(environment.exec("exit 0", timeout_sec=None), 8)
    assert pod.stages == [_PREPARE, _START]


async def test_detached_exec_does_not_launch_if_prepare_identity_changed(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path
) -> None:
    environment, pod = detached
    pod.replace_after_prepare = "uid"
    marker = tmp_path / "launched"
    with pytest.raises(KubernetesPodGoneError):
        await asyncio.wait_for(environment.exec(f"touch {shlex.quote(str(marker))}"), 5)
    assert pod.stages == [_PREPARE]
    assert not marker.exists()


@pytest.mark.parametrize(
    "receiver_code",
    [_STATE_MISSING, _STAT_FAILED],
    ids=["missing-state", "missing-stat"],
)
async def test_detached_exec_refuses_start_routed_to_a_replacement_after_identity_get(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    receiver_code: int,
) -> None:
    environment, pod = detached
    pod.route_stage_to_replacement = _START
    pod.replacement_has_stat = receiver_code != _STAT_FAILED
    marker = tmp_path / "launched"
    with pytest.raises(KubernetesPodGoneError):
        await asyncio.wait_for(environment.exec(f"touch {shlex.quote(str(marker))}"), 5)
    assert pod.stages == [_PREPARE, _START]
    assert pod.replacement_exec_code == receiver_code
    assert not marker.exists()
    assert not list((tmp_path / "replacement").iterdir())


@pytest.mark.parametrize(
    "receiver_code",
    [_STATE_MISSING, _STAT_FAILED],
    ids=["missing-state", "missing-stat"],
)
@pytest.mark.parametrize("stage", [_STATUS, _READ], ids=["status", "read"])
async def test_detached_exec_rechecks_identity_when_an_exec_lands_on_missing_state(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    stage: str,
    receiver_code: int,
) -> None:
    environment, pod = detached
    pod.route_stage_to_replacement = stage
    pod.replacement_has_stat = receiver_code != _STAT_FAILED
    with pytest.raises(KubernetesPodGoneError) as failure:
        await asyncio.wait_for(environment.exec("printf out"), 5)

    assert environment.pod_name in str(failure.value)
    assert environment.namespace in str(failure.value)
    assert pod.replacement_exec_code == receiver_code
    assert pod.stages[-1] == stage
    assert {_CANCEL, _SIGNAL, _CLEANUP}.isdisjoint(pod.stages)
    assert not list((tmp_path / "replacement").iterdir())


async def test_detached_exec_late_start_cannot_launch_after_cancellation(
    detached: tuple[KubernetesEnvironment, _LocalPod], tmp_path: Path
) -> None:
    environment, pod = detached
    pod.defer_stage = _START
    first_poll = asyncio.Event()
    loop = asyncio.get_running_loop()
    pod.on_first_status = lambda: loop.call_soon_threadsafe(first_poll.set)
    marker = tmp_path / "launched"
    task = asyncio.create_task(environment.exec(f"touch {shlex.quote(str(marker))}"))
    try:
        await asyncio.wait_for(first_poll.wait(), 3)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    assert pod.injected == [_START]
    assert pod.stages.count(_START) == 1
    assert pod.state is not None and not pod.state.exists()
    _assert_permit_removed(pod)
    assert pod.deferred_argv is not None
    late = await asyncio.to_thread(
        subprocess.run, pod.deferred_argv, capture_output=True, check=False, timeout=3
    )
    assert late.returncode != 0
    assert not marker.exists()
    assert not pod.state.exists()


async def test_detached_exec_late_prepare_expires_after_cancellation(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    environment.DETACHED_PERMIT_TTL_SEC = 0.5
    pod.defer_stage = _PREPARE
    failure_ready = asyncio.Event()
    loop = asyncio.get_running_loop()
    # Cancel immediately after the worker reports a lost reply, before cleanup.
    task = asyncio.create_task(environment.exec("exit 99"))

    def cancel_prepare() -> None:
        task.cancel()
        failure_ready.set()

    pod.on_deferred = lambda: loop.call_soon_threadsafe(cancel_prepare)
    await asyncio.wait_for(failure_ready.wait(), 3)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    assert pod.stages == [_PREPARE, _CLEANUP]
    assert pod.deferred_argv is not None
    late = await asyncio.to_thread(
        subprocess.run, pod.deferred_argv, capture_output=True, check=False, timeout=3
    )
    assert late.returncode == 0, late.stderr
    assert pod.state is not None and not pod.state.exists()
    permit = pod.state.with_suffix(".permit")
    assert permit.exists()
    async with asyncio.timeout(3):
        while permit.exists():
            await asyncio.sleep(0.02)


async def test_detached_exec_failed_status_publication_ends_untimed_polling(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = detached
    mv = shutil.which("mv")
    assert mv is not None
    _test_executable(
        tmp_path / "mv",
        '#!/bin/sh\nif [ "$3" = status.tmp ]; then\n'
        + "echo 'status rename failed: No space left on device' >&2\nexit 1\nfi\n"
        + f'exec {shlex.quote(mv)} "$@"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    # A process left in the command group must not keep the supervisor's lock.
    with pytest.raises(
        RuntimeError,
        match=r"(?s)supervisor exited without publishing status.*status rename failed",
    ):
        await asyncio.wait_for(environment.exec("sleep 6 & exit 0"), 4)
    assert pod.stages.count(_START) == 1
    assert _READ not in pod.stages
    assert pod.stages[-1] == _CLEANUP
    assert pod.state is not None and not pod.state.exists()
    _assert_permit_removed(pod)


async def test_detached_result_files_stay_open_until_cancelled_read_finishes(
    detached: tuple[KubernetesEnvironment, _LocalPod], monkeypatch: pytest.MonkeyPatch
) -> None:
    environment, pod = detached
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()
    started = asyncio.Event()
    release = threading.Event()
    files: list[BinaryIO] = []
    real_temporary_file = cast(Callable[..., BinaryIO], tempfile.TemporaryFile)

    def track(*args: object, **kwargs: object) -> BinaryIO:
        stream = real_temporary_file(*args, **kwargs)
        files.append(stream)
        read = stream.read

        def blocked_read(size: int = -1) -> bytes:
            assert threading.get_ident() != loop_thread
            loop.call_soon_threadsafe(started.set)
            assert release.wait(5)
            return read(size)

        monkeypatch.setattr(stream, "read", blocked_read)
        return stream

    monkeypatch.setattr(tempfile, "TemporaryFile", track)
    task = asyncio.create_task(environment.exec("printf out; printf err >&2"))
    try:
        await asyncio.wait_for(started.wait(), 3)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        assert len(files) == 2 and all(not file.closed for file in files)
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    assert all(file.closed for file in files)
    assert pod.state is not None and not pod.state.exists()


_STUBBORN_CHILD = """
import os
import signal
import sys
import time
from pathlib import Path

ready, term = map(Path, sys.argv[1:])
signal.signal(signal.SIGTERM, lambda *_: term.touch())
pending = ready.with_suffix('.tmp')
pending.write_text(str(os.getpid()), encoding='ascii')
pending.rename(ready)
time.sleep(30)  # Stay alive past the test watchdog unless killed.
"""


def _running(pid: int) -> bool:
    try:
        status = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return False
    return status.rpartition(") ")[2].split()[0] not in {"Z", "X"}


@pytest.mark.parametrize("timeout_sec", [5, _LONG_SEC], ids=["attached", "detached"])
async def test_gnu_timeout_kills_term_ignoring_root_shell_and_child(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    coreutils: _CoreutilsOnPath,
    tmp_path: Path,
    timeout_sec: int,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    gnu_timeout = shlex.quote(coreutils.real["timeout"])
    fast_timeout = tmp_path / "fast-timeout"
    # Shorten only the command's timeout and grace, not prepare or the lease.
    # Keep the GNU duration and the wrapper's elapsed window the same.
    _test_executable(
        fast_timeout,
        "#!/bin/sh\n"
        + 'if [ "$1" = -k ]; then\n'
        + "    shift 3\n"
        + f"    exec {gnu_timeout} -k 0.5 1 "
        + '"$1" "$2" "$3" "$4" "$5" "$6" 1 "$8"\n'
        + "fi\n"
        + f'exec {gnu_timeout} "$@"\n',
    )
    coreutils.real["timeout"] = str(fast_timeout)
    coreutils.install_with_gnu_fallbacks(default_banner=_GNU_BANNER)
    parent_pid = tmp_path / "parent-pid"
    child_pid = tmp_path / "child-pid"
    child = shlex.join(
        [
            "bash",
            "-c",
            """trap '' TERM; printf '%s\\n' "$$" > "$1"; exec sleep 4""",
            "child",
            str(child_pid),
        ]
    )
    command = (
        "exec </dev/null >/dev/null 2>&1; trap '' TERM; "
        + f'printf "%s\\n" "$$" > {shlex.quote(str(parent_pid))}; '
        + f'{child} & wait "$!"'
    )
    result = await environment.exec(command, user=0, timeout_sec=timeout_sec)
    pids = [int(path.read_text(encoding="ascii")) for path in (parent_pid, child_pid)]
    assert result.return_code == 137, (
        f"Expected SIGKILL, got {result.return_code}. "
        + f"Live task PIDs: {[pid for pid in pids if _running(pid)]}"
    )
    deadline = time.monotonic() + 1
    while any(_running(pid) for pid in pids) and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert not any(_running(pid) for pid in pids), f"Task PIDs: {pids}"


@pytest.mark.parametrize("revoke", [False, True], ids=["consumed", "revoked"])
async def test_detached_exec_retires_the_lease_without_waiting_for_ttl(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    revoke: bool,
) -> None:
    environment, pod = detached
    lease_pid = tmp_path / "lease-pid"
    setsid = shutil.which("setsid")
    assert setsid is not None
    _test_executable(
        tmp_path / "setsid",
        '#!/bin/sh\nif [ "$4" = harbor-detach-permit ]; then\n'
        + f'printf "%s\\n" "$$" > {shlex.quote(str(lease_pid))}\nfi\n'
        + f'exec {shlex.quote(setsid)} "$@"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    if revoke:
        error = k8s_client.ApiException(status=503, reason="revoke before start")
        pod.after_prepare = lambda: setattr(pod, "read_fault", error)
        with pytest.raises(k8s_client.ApiException):
            await environment.exec("exit 99")
    else:
        result = await environment.exec("exit 23")
        assert result.return_code == 23

    pid = int(lease_pid.read_text(encoding="ascii"))
    async with asyncio.timeout(1):
        while _running(pid):
            await asyncio.sleep(0.02)
    _assert_permit_removed(pod)


def _stubborn_child_command(ready: Path, term: Path) -> str:
    return shlex.join([sys.executable, "-c", _STUBBORN_CHILD, str(ready), str(term)])


@pytest.fixture
def stubborn_child(tmp_path: Path) -> Iterator[tuple[str, Path, Path]]:
    ready, term = tmp_path / "child-pid", tmp_path / "child-saw-term"
    child = _stubborn_child_command(ready, term)
    try:
        yield f'{child} & wait "$!"', ready, term
    finally:
        if ready.exists():
            pid = int(ready.read_text(encoding="ascii"))
            if _running(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def _assert_child_terminated(ready: Path, term: Path, pod: _LocalPod) -> None:
    assert term.exists(), "the TERM-ignoring child did not receive SIGTERM"
    pid = int(ready.read_text(encoding="ascii"))
    until = time.monotonic() + 1
    while _running(pid) and time.monotonic() < until:
        time.sleep(0.01)
    assert not _running(pid), (
        "the TERM-ignoring child survived; SIGKILL did not reach it"
    )
    assert _SIGNAL in pod.stages and _CLEANUP in pod.stages
    assert pod.state is not None and not pod.state.exists()


_SHORT_GNU_TIMEOUT_SEC = 1.5


def _command_start_time(path: Path) -> str:
    clock = shlex.join([sys.executable, "-c", "import time; print(time.monotonic())"])
    return f"{clock} > {shlex.quote(str(path))}"


@pytest.fixture
def short_command_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Exercise real GNU timers with a grace longer than the prompt-return bound.
    # Pass the shortened duration to GNU timeout and to its wrapper.
    # Mimic su exiting on TERM before a task process that ignores TERM.
    timeout = shlex.quote(_host_gnu_path("timeout"))
    duration = _SHORT_GNU_TIMEOUT_SEC
    _test_executable(
        tmp_path / "timeout",
        "#!/bin/sh\n"
        + 'if [ "$1" = -k ]; then\n'
        + "    shift 3\n"
        + f"    exec {timeout} -k 2.5 {duration} "
        + f'"$1" "$2" "$3" "$4" "$5" "$6" {duration} "$8"\n'
        + "fi\n"
        + f'exec {timeout} "$@"\n',
    )
    _test_executable(
        tmp_path / "su",
        """#!/bin/sh
if [ "$*" = "--session-command=: --help" ]; then
    printf '%s\\n' --session-command
    exit 0
fi
[ "$1" = nobody ] && [ "$2" = -s ] && [ "$3" = /bin/bash ] || exit 1
[ "$#" -eq 5 ] && [ "$4" = --session-command ] || exit 1
trap 'exit 143' TERM
"$3" -c "$5" &
wait "$!"
""",
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.usefixtures("short_command_timeout")
@pytest.mark.parametrize("timeout", [5, _LONG_SEC], ids=["attached", "detached"])
@pytest.mark.parametrize("user", [0, "nobody"], ids=["root", "task-user"])
@pytest.mark.parametrize(
    "child_ignores_term", [True, False], ids=["mixed-term", "all-responsive"]
)
async def test_exec_watchdog_waits_only_for_live_processes_after_term(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    tmp_path: Path,
    timeout: int,
    user: int | str,
    child_ignores_term: bool,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    _, ready, term = stubborn_child
    parent_pid = tmp_path / "task-shell-pid"
    parent_term = tmp_path / "task-shell-saw-term"
    command_started = tmp_path / "task-started-at"
    handler = f": > {shlex.quote(str(parent_term))}; exit 0"
    if child_ignores_term:
        child = _stubborn_child_command(ready, term)
    else:
        child = shlex.join(
            [
                "bash",
                "-c",
                """printf '%s\\n' "$$" > "$1"; exec sleep 30""",
                "child",
                str(ready),
            ]
        )
    command = (
        "exec </dev/null >/dev/null 2>&1; "
        + f"trap {shlex.quote(handler)} TERM; "
        + f"{_command_start_time(command_started)}; "
        + f'printf "%s\\n" "$$" > {shlex.quote(str(parent_pid))}; '
        + f'{child} & wait "$!"'
    )
    result = await environment.exec(command, user=user, timeout_sec=timeout)
    elapsed = time.monotonic() - float(command_started.read_text(encoding="ascii"))
    assert parent_term.exists(), "the task shell did not handle TERM"
    pids = [int(path.read_text(encoding="ascii")) for path in (parent_pid, ready)]
    async with asyncio.timeout(1):
        while any(_running(pid) for pid in pids):
            await asyncio.sleep(0.01)
    assert _SIGNAL not in pod.stages, (
        "GNU timeout must clean up without a runner signal"
    )
    if child_ignores_term:
        assert term.exists()
        assert result.return_code == 137, result.stderr
    else:
        assert result.return_code == 124, result.stderr
        assert elapsed < _SHORT_GNU_TIMEOUT_SEC + 2, f"returned after {elapsed:.2f}s"


@pytest.mark.usefixtures("short_command_timeout")
@pytest.mark.parametrize(
    ("timeout", "user", "finish", "code"),
    [
        (5, 0, "exit 0", 0),
        (_LONG_SEC, 0, "exit 0", 0),
        (_LONG_SEC, "nobody", "exit 0", 0),
        (None, "nobody", "exit 0", 0),
        (_LONG_SEC, "nobody", "exit 124", 124),
        (_LONG_SEC, "nobody", 'kill -TERM "$$"', 143),
    ],
    ids=[
        "root-attached",
        "root-detached",
        "task-user-timed-exit",
        "task-user-untimed-exit",
        "task-user-exit-124",
        "task-user-self-term",
    ],
)
async def test_normal_exec_returns_promptly_and_keeps_its_background_process(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    tmp_path: Path,
    timeout: int | None,
    user: int | str,
    finish: str,
    code: int,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    _, ready, term = stubborn_child
    child = _stubborn_child_command(ready, term)
    ready_path = shlex.quote(str(ready))
    command_started = tmp_path / "task-started-at"
    command = (
        f"{_command_start_time(command_started)}; "
        + f"{child} </dev/null >/dev/null 2>&1 & "
        + f"while [ ! -s {ready_path} ]; do sleep 0.02; done; {finish}"
    )
    result = await environment.exec(command, user=user, timeout_sec=timeout)
    elapsed = time.monotonic() - float(command_started.read_text(encoding="ascii"))
    pid = int(ready.read_text(encoding="ascii"))
    assert _running(pid), "the background child died when the task completed"
    assert result.return_code == code, result.stderr
    assert elapsed < _SHORT_GNU_TIMEOUT_SEC, f"returned after {elapsed:.2f}s"
    assert _SIGNAL not in pod.stages
    if timeout != 5:
        assert pod.state is not None and not pod.state.exists()
        _assert_permit_removed(pod)
    await asyncio.sleep(15)
    assert _running(pid), "the background child died within 15s of task completion"
    assert not term.exists()


@pytest.mark.usefixtures("short_command_timeout")
@pytest.mark.parametrize(
    ("timeout", "stderr"),
    [(5, "Terminated\n"), (_LONG_SEC, "")],
    ids=["attached", "detached"],
)
async def test_exec_that_signals_its_own_group_returns_as_at_87650339(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    tmp_path: Path,
    timeout: int,
    stderr: str,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    _, ready, term = stubborn_child
    child = _stubborn_child_command(ready, term)
    command_started = tmp_path / "task-started-at"
    command = (
        f"{_command_start_time(command_started)}; "
        + f"{child} </dev/null >/dev/null 2>&1 & "
        + f"while [ ! -s {shlex.quote(str(ready))} ]; do sleep 0.02; done; "
        + "printf ran; kill 0"
    )
    result = await environment.exec(command, user=0, timeout_sec=timeout)
    elapsed = time.monotonic() - float(command_started.read_text(encoding="ascii"))
    pid = int(ready.read_text(encoding="ascii"))
    assert (result.stdout, result.stderr, result.return_code) == ("ran", stderr, 143)
    assert elapsed < _SHORT_GNU_TIMEOUT_SEC, f"returned after {elapsed:.2f}s"
    # Outlast the short timeout and its grace: nothing may kill it later.
    await asyncio.sleep(_SHORT_GNU_TIMEOUT_SEC + 3)
    assert _running(pid), "the background child died after the command ended"


@pytest.mark.parametrize("removed", ["directory", "directory-and-receiver", "root"])
async def test_detached_exec_reports_missing_state_and_signals_the_confirmed_group(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    tmp_path: Path,
    removed: str,
) -> None:
    environment, pod = detached
    command, ready, term = stubborn_child
    leader_term = tmp_path / "leader-saw-term"
    term_handler = shlex.join(["touch", str(leader_term)]) + "; exit 0"
    command = f"trap {shlex.quote(term_handler)} TERM; {command}"
    pod.on_first_status = partial(_wait_for_file, ready, seconds=_CHILD_READY_SEC)

    def remove_state() -> None:
        assert pod.state is not None
        if removed == "root":
            shutil.rmtree(pod.state.parent)
        else:
            shutil.rmtree(pod.state)
            if removed == "directory-and-receiver":
                pod.state.with_suffix(".receiver").rmdir()

    pod.on_running = remove_state
    with pytest.raises(RuntimeError, match="state directory disappeared"):
        await asyncio.wait_for(
            environment.exec(command, user="root"), _SHELL_WATCHDOG_SEC
        )
    assert leader_term.exists(), "the group leader did not run its TERM handler"
    _assert_child_terminated(ready, term, pod)
    assert pod.stages[-1] == _CLEANUP
    _assert_permit_removed(pod)


@pytest.mark.parametrize("confirmed", [False, True], ids=["unconfirmed", "mismatched"])
async def test_detached_exec_does_not_signal_after_losing_state_without_valid_proof(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    confirmed: bool,
) -> None:
    environment, pod = detached
    command, ready, term = stubborn_child

    def remove_root() -> None:
        assert pod.state is not None
        shutil.rmtree(pod.state.parent)

    def before_status() -> None:
        _wait_for_file(ready, seconds=_CHILD_READY_SEC)
        if not confirmed:
            remove_root()
            return
        assert pod.state is not None
        started = pod.state / "started"
        pgid, start_time = started.read_text(encoding="ascii").split()
        started.write_text(f"{pgid} {int(start_time) + 1}\n", encoding="ascii")
        pod.on_running = remove_root

    pod.on_first_status = before_status
    with pytest.raises(RuntimeError, match="state directory disappeared"):
        await asyncio.wait_for(
            environment.exec(command, user="root"), _SHELL_WATCHDOG_SEC
        )

    assert not term.exists()
    assert _running(int(ready.read_text(encoding="ascii")))
    _assert_permit_removed(pod)


async def test_detached_exec_client_deadline_kills_group_and_cleans_up(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = detached
    command, ready, term = stubborn_child
    pod.on_first_status = partial(_wait_for_file, ready, seconds=_CHILD_READY_SEC)
    loop = asyncio.get_running_loop()
    run_detached = environment._exec_detached  # pyright: ignore[reportPrivateUsage]

    async def run_with_controlled_deadline(
        script: str,
        *,
        needs_su: bool,
        deadline: asyncio.Timeout,
        timeout_sec: int | None,
    ) -> ExecResult:
        def expire_deadline() -> None:
            loop.call_soon_threadsafe(deadline.reschedule, loop.time())

        def after_first_running_status() -> None:
            # The next poll cannot start until the runner records the first reply.
            pod.on_running = expire_deadline

        pod.on_running = after_first_running_status
        return await run_detached(
            script, needs_su=needs_su, deadline=deadline, timeout_sec=timeout_sec
        )

    monkeypatch.setattr(environment, "_exec_detached", run_with_controlled_deadline)
    result = await asyncio.wait_for(
        environment.exec(command, timeout_sec=_LONG_SEC), _SHELL_WATCHDOG_SEC
    )
    assert (result.stdout, result.stderr, result.return_code) == (
        None,
        f"Command timed out after {_LONG_SEC} seconds",
        TIMEOUT_EXIT_CODE,
    )
    _assert_child_terminated(ready, term, pod)


async def test_detached_exec_cancellation_kills_group_and_cleans_up(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    stubborn_child: tuple[str, Path, Path],
) -> None:
    environment, pod = detached
    command, ready, term = stubborn_child
    task = asyncio.create_task(environment.exec(command, timeout_sec=None))
    try:
        await asyncio.to_thread(_wait_for_file, ready)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    _assert_child_terminated(ready, term, pod)


@final
class _InertCancelTransport:
    """Exercise the real signal script using fixtures instead of kernel processes."""

    # These identities exceed Linux's PID limit. The Bash fixture records kill calls.
    pgid = "9000001"
    child = "9000002"
    timing = DetachedTiming(
        attempt_sec=0.05,
        start_sec=2,
        poll_sec=0,
        grace_sec=0.075,
        permit_sec=2,
        outage_sec=2,
        backoff_sec=0.01,
        max_backoff_sec=0.01,
    )

    def __init__(self, scratch: Path, *, multiline_name: bool = False) -> None:
        self.runtime = scratch / "run"
        self.runtime.mkdir()
        self.runtime.chmod(0o755)
        self.proc = scratch / "proc"
        self.proc.mkdir()
        self.process_name = "fake\n) task" if multiline_name else "fake ) task"
        self.audit = scratch / "signals"
        self.bash_env = scratch / "capture-signals.sh"
        self.bash_env.write_text(
            'kill() { printf \'%s %s\\n\' "$2" "$4" >> "$INERT_AUDIT"; }\n',
            encoding="ascii",
        )
        self.procs = {
            self.pgid: ("101", self.pgid, self.pgid),
            self.child: ("102", self.pgid, self.pgid),
        }
        self.container = "original"
        self.state_fault: str | None = None
        self.fail_term_once = False
        self.lose_term_reply_once = False
        self.on_term: Callable[[], None] | None = None
        self.term_at: float | None = None
        self.polling = asyncio.Event()
        self.operations: list[str] = []
        self.delivered: list[str] = []
        self._published = False

    async def identity(self, attempt_timeout_sec: float) -> tuple[str, str]:
        assert 0 < attempt_timeout_sec <= self.timing.attempt_sec
        return "pod", self.container

    def apply_state_fault(self, fault: str | None) -> None:
        self.state_fault = fault
        if fault == "runtime-missing":
            self.runtime.rmdir()
        elif fault == "runtime-unsafe":
            self.runtime.chmod(0o777)

    def _signal(
        self, script: str, stage: str, args: list[str]
    ) -> subprocess.CompletedProcess[bytes]:
        for entry in self.proc.iterdir():
            (entry / "stat").unlink()
            entry.rmdir()
        for pid, (start_time, group, session) in self.procs.items():
            entry = self.proc / pid
            entry.mkdir()
            fields = " ".join(["S", "1", group, session, *["0"] * 15, start_time])
            (entry / "stat").write_text(
                f"{pid} ({self.process_name}) {fields}\n", encoding="ascii"
            )
        self.audit.write_bytes(b"")
        # Redirect reads to proc fixtures. The kill override records instead of signalling.
        script = script.replace('"/proc/', '"$INERT_PROC/').replace(
            "/proc/", '"$INERT_PROC"/'
        )
        if PATH_ASSIGNMENTS in script:
            script = _remap_detached_path_assignments(script, self.runtime)
        return subprocess.run(
            ["sh", "-c", script, stage, *args],
            env={
                **os.environ,
                "BASH_ENV": str(self.bash_env),
                "INERT_PROC": str(self.proc),
                "INERT_AUDIT": str(self.audit),
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=3,
        )

    async def run(
        self,
        argv: list[str],
        *,
        attempt_timeout_sec: float,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> tuple[int, bytes, bytes]:
        assert 0 < attempt_timeout_sec <= self.timing.attempt_sec
        assert stdout_sink is None and stderr_sink is None
        _, _, script, stage, *args = argv
        if stage == _PREPARE:
            return 0, _fixture_prepare_reply(), b""
        if stage == _START:
            return 0, b"", b""
        if stage == _STATUS:
            if not self._published:
                self._published = True
                return 0, f"{self.pgid} 101\nrunning\n".encode(), b""
            # The second poll can run only after the runner has recorded the mark.
            self.polling.set()
            await asyncio.Future[None]()
            raise AssertionError("the held status poll must be cancelled")
        if stage == _CLEANUP:
            self.operations.append("cleanup")
            if self.state_fault == "state-root-missing":
                return _STATE_MISSING, b"", b""
            if self.state_fault == "runtime-missing":
                return 1, b"", b"runtime directory is missing"
            if self.state_fault == "runtime-unsafe":
                return 1, b"", b"unsafe runtime directory"
            return 0, b"", b""
        assert stage == _SIGNAL
        action = args[0]
        self.operations.append(action)
        if action == "TERM" and self.fail_term_once:
            self.fail_term_once = False
            raise WebSocketConnectionClosedException("TERM request did not arrive")
        done = self._signal(script, stage, args)
        for reading in self.audit.read_text(encoding="ascii").splitlines():
            assert reading == f"{action} -{self.pgid}"
            self.delivered.append(action)
            if action == "TERM":
                self.term_at = asyncio.get_running_loop().time()
                if self.on_term is not None:
                    on_term, self.on_term = self.on_term, None
                    on_term()
                if self.lose_term_reply_once:
                    self.lose_term_reply_once = False
                    raise WebSocketConnectionClosedException("TERM reply was lost")
            elif action == "KILL":
                assert self.term_at is not None
                assert asyncio.get_running_loop().time() >= (
                    self.term_at + self.timing.grace_sec
                )
        return done.returncode, done.stdout, done.stderr


async def _interrupt_inert_exec(
    transport: _InertCancelTransport, interrupt: str, *, state_fault: str | None = None
) -> None:
    detached = DetachedExec(
        transport.run, transport.identity, transport.timing, pod_label="inert test pod"
    )
    deadline = asyncio.timeout(None)
    task = asyncio.create_task(
        detached.run("inert command", needs_su=False, deadline=deadline)
    )
    try:
        await asyncio.wait_for(transport.polling.wait(), 3)
        transport.apply_state_fault(state_fault)
        if interrupt == "deadline":
            deadline.reschedule(asyncio.get_running_loop().time())
        else:
            assert interrupt == "cancel"
            task.cancel()
        await asyncio.wait({task}, timeout=3)
        assert task.done(), "detached cleanup did not finish"
        error = TimeoutError if interrupt == "deadline" else asyncio.CancelledError
        with pytest.raises(error):
            task.result()
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("interrupt", ["cancel", "deadline"])
@pytest.mark.parametrize(
    "state_fault",
    [
        "command-directory-missing",
        "state-root-missing",
        "runtime-missing",
        "runtime-unsafe",
    ],
)
async def test_detached_exec_signals_across_unusable_state(
    interrupt: str, state_fault: str, tmp_path: Path
) -> None:
    transport = _InertCancelTransport(tmp_path)
    await _interrupt_inert_exec(transport, interrupt, state_fault=state_fault)
    assert transport.operations == ["snapshot", "TERM", "KILL", "cleanup"]
    assert transport.delivered == ["TERM", "KILL"]


async def test_detached_exec_retries_term_after_transient_delivery_failure(
    tmp_path: Path,
) -> None:
    transport = _InertCancelTransport(tmp_path)
    transport.fail_term_once = True

    await _interrupt_inert_exec(transport, "cancel")

    assert transport.delivered == ["TERM", "KILL"]


@pytest.mark.parametrize("interrupt", ["cancel", "deadline"])
@pytest.mark.parametrize("lose_reply", [False, True], ids=["reply", "lost-reply"])
@pytest.mark.parametrize(
    "multiline_name", [False, True], ids=["single-line", "multiline"]
)
async def test_detached_exec_kills_recorded_member_after_leader_exits(
    interrupt: str, lose_reply: bool, multiline_name: bool, tmp_path: Path
) -> None:
    transport = _InertCancelTransport(tmp_path, multiline_name=multiline_name)
    transport.lose_term_reply_once = lose_reply

    def leader_exits() -> None:
        del transport.procs[transport.pgid]
        transport.apply_state_fault("state-root-missing")

    transport.on_term = leader_exits
    await _interrupt_inert_exec(transport, interrupt)
    signals = ["TERM", "TERM", "KILL"] if lose_reply else ["TERM", "KILL"]
    assert transport.delivered == signals
    assert transport.operations == ["snapshot", *signals, "cleanup"]


@pytest.mark.parametrize(
    ("fault", "diagnostic"),
    [
        ("lock-error", "could not acquire launch lock"),
        ("outage", "Lost detached exec cancel during an outage"),
        ("missing-receiver", "Unsafe detached exec state path"),
        ("unreadable", "Unsafe detached exec state path"),
        ("empty", ""),
        ("invalid", "invalid process group"),
        ("transient-no-mark", None),
    ],
)
async def test_detached_exec_retains_state_when_start_mark_is_unconfirmed(
    fault: str, diagnostic: str | None, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    transport = _InertCancelTransport(tmp_path)
    if fault == "lock-error":
        transport.timing = replace(transport.timing, attempt_sec=2)
    state_root = transport.runtime / Path(STATE_ROOT).name
    state_root.mkdir(mode=0o700)
    directory = state_root / "harbor-exec-unconfirmed"
    directory.mkdir(mode=0o700)
    if fault != "missing-receiver":
        directory.with_suffix(".receiver").mkdir(mode=0o700)
    stdin = directory / "stdin"
    stdin.touch()
    supervisor_stderr = directory / "supervisor.stderr"
    supervisor_stderr.write_bytes(b"saved diagnostic\n")
    started = directory / "started"
    if fault == "unreadable":
        started.mkdir()
    elif fault == "empty":
        started.touch()
    elif fault == "invalid":
        started.write_bytes(b"1 101\n")
    elif fault != "transient-no-mark":
        started.write_bytes(f"{transport.pgid} 101\n".encode())
    original_error = RuntimeError("original status failure")
    fail_once = fault == "transient-no-mark"

    async def run(
        argv: list[str],
        *,
        attempt_timeout_sec: float,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> tuple[int, bytes, bytes]:
        nonlocal fail_once
        assert 0 < attempt_timeout_sec <= transport.timing.attempt_sec
        assert stdout_sink is None and stderr_sink is None
        _, _, script, stage, *args = argv
        if stage == _PREPARE:
            return 0, _fixture_prepare_reply(), b""
        if stage == _START:
            return 0, b"", b""
        if stage == _STATUS:
            raise original_error
        # Only the revoke and removal scripts run, against fixture state.
        assert stage in {_CANCEL, _CLEANUP}
        if stage == _CANCEL and (fault == "outage" or fail_once):
            fail_once = False
            raise WebSocketConnectionClosedException("cancel stream unavailable")
        # Release the lock before any follow-on cleanup can run.
        with (
            (directory / "lock").open("ab")
            if stage == _CANCEL and fault == "lock-error"
            else nullcontext()
        ) as launch_lock:
            if launch_lock is not None:
                fcntl.flock(launch_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            done = subprocess.run(
                [
                    "sh",
                    "-c",
                    _remap_detached_path_assignments(script, transport.runtime),
                    stage,
                    str(directory),
                    *args[1:],
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=attempt_timeout_sec if launch_lock is not None else 3,
            )
        return done.returncode, done.stdout, done.stderr

    detached = DetachedExec(
        run, transport.identity, transport.timing, pod_label="inert test pod"
    )
    with pytest.raises(RuntimeError) as failure:
        await detached.run("inert command", needs_su=False, deadline=asyncio.timeout(3))
    assert failure.value is original_error
    warning = "Could not confirm detached exec start mark"
    if diagnostic is None:
        assert not directory.exists()
        assert warning not in caplog.text
    else:
        assert supervisor_stderr.read_bytes() == b"saved diagnostic\n"
        assert stdin.exists() == (fault in {"lock-error", "outage"})
        assert any(
            warning in message and diagnostic in message for message in caplog.messages
        )


@pytest.mark.parametrize(
    "changed", ["pid", "start-time", "group", "session", "leader", "container"]
)
async def test_detached_exec_rejects_changed_proof_after_term(
    changed: str, tmp_path: Path
) -> None:
    transport = _InertCancelTransport(tmp_path)

    def replace_identity() -> None:
        del transport.procs[transport.pgid]
        child = transport.procs[transport.child]
        if changed == "pid":
            transport.procs["9000003"] = transport.procs.pop(transport.child)
        elif changed == "leader":
            transport.procs[transport.pgid] = ("103", transport.pgid, transport.pgid)
        elif changed == "container":
            transport.container = "replacement"
        else:
            start, group, session = child
            transport.procs[transport.child] = (
                "103" if changed == "start-time" else start,
                "9000003" if changed == "group" else group,
                "9000003" if changed == "session" else session,
            )

    transport.on_term = replace_identity
    await _interrupt_inert_exec(transport, "cancel")
    assert transport.delivered == ["TERM"]
    if changed == "container":
        assert transport.operations == ["snapshot", "TERM"]
    else:
        assert transport.operations == ["snapshot", "TERM", "KILL", "cleanup"]


async def test_detached_exec_at_120_seconds_uses_one_attached_exec(
    detached: tuple[KubernetesEnvironment, _LocalPod],
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    result = await asyncio.wait_for(
        environment.exec("echo attached", timeout_sec=120), 8
    )
    assert (result.stdout, result.stderr, result.return_code) == ("attached\n", "", 0)
    assert pod.stages == [_ATTACHED]


async def test_detached_exec_requires_explicit_bounded_opener(
    detached: tuple[KubernetesEnvironment, _LocalPod], monkeypatch: pytest.MonkeyPatch
) -> None:
    environment, pod = detached
    pod.allow_attached = True

    def attached(
        pod_name: str, namespace: str, argv: list[str], stdin: bool
    ) -> FakeExecStream:
        return pod.open_exec(pod_name, namespace, argv, stdin)

    monkeypatch.setattr(
        environment, "_connected_apis", KubernetesApis(pod, pod, attached)
    )
    result = await environment.exec("echo attached", timeout_sec=120)
    assert (result.stdout, result.stderr, result.return_code) == ("attached\n", "", 0)
    with pytest.raises(
        RuntimeError, match=r"requires KubernetesApis\.open_exec_bounded"
    ):
        await environment.exec("exit 99")
    assert pod.stages == [_ATTACHED]


async def test_detached_exec_matches_attached_cwd_env_user_and_remote_timeout(
    detached: tuple[KubernetesEnvironment, _LocalPod],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, pod = detached
    pod.allow_attached = True
    timeout = _host_gnu_path("timeout")
    # Use real GNU timeout on both paths, changing only the detached duration
    # passed to it, so a regression need not take two minutes to observe.
    _test_executable(
        tmp_path / "timeout",
        "#!/bin/bash\n"
        + 'args=("$@"); for i in "${!args[@]}"; do '
        + f"if [[ ${{args[i]}} == {_LONG_SEC} ]]; then args[i]=1; fi; done\n"
        + f'exec {shlex.quote(timeout)} "${{args[@]}}"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    cwd = tmp_path / "working dir"
    cwd.mkdir()
    command = 'printf "%s|%s|%s" "$PWD" "$GREETING" "$(id -u)"; sleep 10'
    kwargs = {"GREETING": "spaces and '$'"}
    attached = await asyncio.wait_for(
        environment.exec(command, cwd=str(cwd), env=kwargs, user=0, timeout_sec=1), 8
    )
    background = await asyncio.wait_for(
        environment.exec(
            command, cwd=str(cwd), env=kwargs, user=0, timeout_sec=_LONG_SEC
        ),
        8,
    )
    expected = (f"{cwd}|{kwargs['GREETING']}|{os.getuid()}", 124)
    for result in (attached, background):
        assert (result.stdout, result.return_code) == expected
        assert result.stderr in ("", "Terminated\n")
    assert pod.stages.pop(0) == _ATTACHED
    _assert_read_and_cleanup(pod)
