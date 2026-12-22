"""Measure each public transfer in a fresh Linux process (256 MiB by default)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import random
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO, final

import pytest

from harbor_kubernetes.environment import KubernetesApis, KubernetesEnvironment
from harbor_kubernetes.testing import NAMESPACE, POD, FakeCluster, fake_environment

_FRAME_BYTES = 64 * 1024
_KIB_PER_MIB = 1024
_GIB_BYTES = 1024**3
_LIMIT_KIB = 64 * _KIB_PER_MIB
_METHODS = ("upload_file", "upload_dir", "download_file", "download_dir")
_MEMBER = "nested/payload.bin"
_FILE_MODE = 0o751
_REMOTE_PATH = "/remote/payload"


@final
class _TransferStream:
    """One frame of stdout, or one frame of stdin checked and consumed at a time."""

    def __init__(
        self, *, source: BinaryIO | None = None, archive_sink: BinaryIO | None = None
    ) -> None:
        self.source = source
        self.archive_sink = archive_sink
        self.advertised = 0
        self.count = 0
        self.digest = hashlib.sha256()
        self.frame = b""
        self.closed = False
        self.returncode: int | None = None

    @property
    def sock(self) -> _TransferStream:
        return self

    def ping(self) -> None:
        pass

    def write_stdin(self, data: str | bytes) -> None:
        assert isinstance(data, bytes)
        assert 0 < len(data) <= _FRAME_BYTES
        self.count += len(data)
        self.digest.update(data)
        if self.archive_sink is not None:
            self.archive_sink.write(data)

    def update(self, timeout: float | None = 0) -> None:
        del timeout
        if self.frame or self.closed or self.returncode is not None:
            return
        if self.source is not None:
            self.frame = self.source.read(_FRAME_BYTES)
            if self.frame:
                self.count += len(self.frame)
                self.digest.update(self.frame)
                return
        else:
            assert self.count == self.advertised
        self.returncode = 0

    def is_open(self) -> bool:
        return not self.closed and self.returncode is None

    def peek_stdout(self, timeout: float = 0) -> bytes:
        del timeout
        return self.frame

    def read_stdout(self, timeout: float | None = None) -> bytes:
        del timeout
        frame, self.frame = self.frame, b""
        return frame

    def peek_stderr(self, timeout: float = 0) -> bytes:
        del timeout
        return b""

    def read_stderr(self, timeout: float | None = None) -> bytes:
        del timeout
        return b""

    def close(self) -> None:
        self.closed = True


@final
class _TransferOpener:
    def __init__(self, method: str, stream: _TransferStream) -> None:
        self.method = method
        self.stream = stream
        self.opened = False

    def open_exec(
        self, pod: str, namespace: str, command: list[str], stdin: bool
    ) -> _TransferStream:
        assert (pod, namespace) == (POD, NAMESPACE)
        assert not self.opened, "expected one transfer exec"
        self.opened = True
        assert stdin == self.method.startswith("upload_")
        if stdin:
            self.stream.advertised = int(command[4])
            assert command[5] == _REMOTE_PATH
            if self.method == "upload_file":
                assert command[6] == f"{_FILE_MODE:o}"
        else:
            assert command[4] == _REMOTE_PATH
        return self.stream


def _write_payload(path: Path, size: int) -> bytes:
    rng = random.Random(0)
    digest = hashlib.sha256()
    with path.open("wb") as payload:
        while size:
            frame = rng.randbytes(min(size, _FRAME_BYTES))
            payload.write(frame)
            digest.update(frame)
            size -= len(frame)
    path.chmod(_FILE_MODE)
    return digest.digest()


def _rss_kib() -> tuple[int, int | None]:
    counters = {
        name: int(value.split()[0])
        for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines()
        for name, _, value in (line.partition(":"),)
        if name in ("VmRSS", "VmHWM")
    }
    return counters["VmRSS"], counters.get("VmHWM")


async def _measure(method: str, root: Path, size: int) -> tuple[int, str]:
    source = root / "source"
    payload = source / _MEMBER
    payload.parent.mkdir(parents=True)
    digest = _write_payload(payload, size)
    archive_path = root / "archive.tar"
    target = root / "target"
    if method == "download_dir":
        with tarfile.open(archive_path, "w") as archive:
            archive.add(payload.parent, arcname="nested")
        payload.unlink()

    with ExitStack() as stack:
        download = None
        archive_sink = None
        expected_download_digest = None
        download_count = 0
        if method.startswith("download_"):
            download = stack.enter_context(
                (archive_path if method == "download_dir" else payload).open("rb")
            )
            download_count = os.fstat(download.fileno()).st_size
            expected_download_digest = digest
            if method == "download_dir":
                expected_download_digest = hashlib.file_digest(
                    download, "sha256"
                ).digest()
                download.seek(0)
        elif method == "upload_dir":
            archive_sink = stack.enter_context(archive_path.open("w+b"))
        stream = _TransferStream(source=download, archive_sink=archive_sink)
        opener = _TransferOpener(method, stream)
        pod = FakeCluster()
        environment = fake_environment(KubernetesEnvironment, root, pod)
        setattr(
            environment, "_connected_apis", KubernetesApis(pod, pod, opener.open_exec)
        )
        # Warm the executor before measuring. VmHWM is specific to the child's new
        # address space; ru_maxrss can inherit a much larger peak from pytest.
        await asyncio.to_thread(_rss_kib)
        baseline, high_water = _rss_kib()
        observed = baseline
        stop = threading.Event()

        def sample_rss() -> None:
            nonlocal observed
            while not stop.wait(0.002):
                observed = max(observed, _rss_kib()[0])

        # gVisor does not expose VmHWM. Sample VmRSS there rather than trusting
        # the inherited ru_maxrss, which can hide even a large allocation.
        sampler = None
        if high_water is None:
            sampler = threading.Thread(target=sample_rss)
            sampler.start()
        try:
            if method == "upload_file":
                await environment.upload_file(payload, _REMOTE_PATH)
            elif method == "upload_dir":
                await environment.upload_dir(source, _REMOTE_PATH)
            elif method == "download_file":
                await environment.download_file(_REMOTE_PATH, target)
            else:
                await environment.download_dir(_REMOTE_PATH, target)
        finally:
            if sampler is not None:
                stop.set()
                sampler.join()
        rss, high_water = _rss_kib()
        # The starting sample is part of the interval. A later VmHWM read can
        # report fewer pages than the starting VmRSS sample.
        peak = max(baseline, rss, observed if high_water is None else high_water)
        growth = peak - baseline

        assert opener.opened and stream.closed
        if method == "upload_file":
            assert stream.advertised == stream.count == size
            assert stream.digest.digest() == digest
        elif method == "upload_dir":
            assert archive_sink is not None
            assert archive_sink.tell() == stream.advertised == stream.count
            archive_sink.seek(0)
            with tarfile.open(fileobj=archive_sink, mode="r:") as archive:
                assert archive.getnames() == ["nested", _MEMBER]
                assert archive.getmember("nested").isdir()
                member = archive.getmember(_MEMBER)
                assert (member.uid, member.gid, member.uname, member.gname) == (
                    0,
                    0,
                    "root",
                    "root",
                )
                assert (member.mode, member.size) == (_FILE_MODE, size)
                unpacked = archive.extractfile(member)
                assert isinstance(unpacked, io.BufferedReader)
                with unpacked:
                    # The underlying raw stream type does not affect file_digest.
                    received = hashlib.file_digest(unpacked, "sha256")  # pyright: ignore[reportUnknownArgumentType]
                    assert received.digest() == digest
        else:
            assert stream.count == download_count
            assert stream.digest.digest() == expected_download_digest
            if method == "download_dir":
                target /= _MEMBER
                assert stat.S_IMODE(target.stat().st_mode) == _FILE_MODE
            assert target.stat().st_size == size
            with target.open("rb") as result:
                assert hashlib.file_digest(result, "sha256").digest() == digest
        return growth, "sampled VmRSS" if high_water is None else "VmHWM"


@pytest.mark.skipif(sys.platform != "linux", reason="measures peak Linux RSS")
def test_transfer_memory() -> None:
    if "HARBOR_TRANSFER_BYTES" in os.environ:
        size = int(os.environ["HARBOR_TRANSFER_BYTES"])
        assert size > 0, "HARBOR_TRANSFER_BYTES must be positive"
    else:
        mib = int(os.environ.get("HARBOR_TRANSFER_MIB", "256"))
        assert mib > 0, "HARBOR_TRANSFER_MIB must be positive"
        size = mib * 1024**2

    started_gib = (size + _GIB_BYTES - 1) // _GIB_BYTES
    timeout_sec = 180 * started_gib
    require_peak = os.environ.get("HARBOR_MEMORY_REQUIRE_VMHWM") == "1"
    measurements: list[str] = []
    failures = 0
    # One pytest item keeps all four transfers serial even under pytest-xdist.
    for method in _METHODS:
        with tempfile.TemporaryDirectory(prefix=f"harbor-{method}-") as scratch:
            try:
                run = subprocess.run(
                    [sys.executable, __file__, method, scratch, str(size)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout_sec,
                    env={**os.environ, "TMPDIR": scratch},
                )
            except subprocess.TimeoutExpired:
                failures += 1
                measurements.append(
                    f"{method}: subprocess did not finish within {timeout_sec} s"
                )
                continue
            if run.returncode != 0:
                failures += 1
                measurements.append(
                    f"{method}: subprocess exited {run.returncode}\n{run.stdout}{run.stderr}"
                )
                continue
            raw_growth, counter = run.stdout.strip().split(" ", 1)
            growth = int(raw_growth)
            if counter != "VmHWM":
                failures += require_peak
                measurements.append(
                    f"{method}: {growth / _KIB_PER_MIB:.2f} MiB sampled VmRSS growth "
                    + "(diagnostic only; VmHWM is unavailable)"
                )
                continue
            passed = 0 <= growth < _LIMIT_KIB
            failures += not passed
            verdict = "pass" if passed else "FAIL"
            measurements.append(
                f"{method}: {growth / _KIB_PER_MIB:.2f} MiB peak RSS growth via {counter}"
                + f" ({verdict}; required <64 MiB)"
            )
    report = f"{size} bytes per transfer:\n" + "\n".join(measurements)
    print(report)
    assert failures == 0, report


if __name__ == "__main__":
    method, scratch, count = sys.argv[1:]
    print(*asyncio.run(_measure(method, Path(scratch), int(count))))
