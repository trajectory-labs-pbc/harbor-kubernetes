"""Binary Kubernetes exec and tar-transfer primitives."""

from __future__ import annotations

import io
import tarfile
import time
from pathlib import Path
from typing import BinaryIO, Final, Protocol

MISSING_PATH_EXIT: Final = 44
DIRECTORY_PATH_EXIT: Final = 45
TIMEOUT_EXIT_CODE: Final = 124
TIMEOUT_KILL_AFTER_SEC: Final = 10
_EXEC_KEEPALIVE_SEC: Final = 30.0
_STDIN_FRAME_BYTES: Final = 64 * 1024

_CHECK_UPLOAD_SIZE = (
    'received=$(wc -c < "$upload") && '
    'if [ "$received" -ne "$1" ]; then '
    'printf "Upload truncated: expected %s bytes, received %s\\n" "$1" "$received" >&2; '
    "exit 1; fi"
)


def _reading_every_advertised_byte(steps: str) -> str:
    """Make an upload command read its whole advertised byte count, also on failure.

    An exec keeps the command's input open until the command exits, so a command whose
    step fails and stops reading never returns. The steps read from `head -c "$1"`, so
    no step reads past the count. When a step fails, `cat` reads what is left of the
    count, and the command exits with the step's status.
    """
    return f'head -c "$1" | {{ {steps}; s=$?; cat > /dev/null; exit "$s"; }}'


UPLOAD_FILE_SCRIPT = _reading_every_advertised_byte(
    'umask 022 && mkdir -p "$(dirname "$2")" && upload=$2 && head -c "$1" > "$upload" && '
    + _CHECK_UPLOAD_SIZE
    + ' && chmod "$3" "$upload"'
)
UPLOAD_DIR_SCRIPT = _reading_every_advertised_byte(
    'umask 022 && mkdir -p "$2" && upload=$(mktemp) && '
    + "trap 'rm -f \"$upload\"' EXIT && "
    + 'head -c "$1" > "$upload" && '
    + _CHECK_UPLOAD_SIZE
    + ' && tar -xf "$upload" -C "$2"'
)
DOWNLOAD_FILE_SCRIPT = (
    f'[ -e "$1" ] || exit {MISSING_PATH_EXIT}; '
    + f'[ -d "$1" ] && exit {DIRECTORY_PATH_EXIT}; '
    + 'exec cat -- "$1"'
)
DOWNLOAD_DIR_SCRIPT = (
    f'[ -d "$1" ] || exit {MISSING_PATH_EXIT}; cd "$1" && exec tar -cf - .'
)


class KubernetesExecStreamClosedError(RuntimeError):
    """Raised when an exec stream closes without reporting a command status."""


class KubernetesPodGoneError(RuntimeError):
    """Raised when the trial's pod or main container is gone or replaced."""


class _Pingable(Protocol):
    def ping(self) -> None: ...


class ExecStream(Protocol):
    """The websocket surface used by a Kubernetes exec operation."""

    @property
    def sock(self) -> _Pingable: ...

    def is_open(self) -> bool: ...

    def update(self, timeout: float | None = 0) -> None: ...

    def peek_stdout(self, timeout: float = 0) -> str | bytes: ...

    def read_stdout(self, timeout: float | None = None) -> str | bytes: ...

    def peek_stderr(self, timeout: float = 0) -> str | bytes: ...

    def read_stderr(self, timeout: float | None = None) -> str | bytes: ...

    def write_stdin(self, data: str | bytes) -> None: ...

    @property
    def returncode(self) -> int | None: ...

    def close(self) -> None: ...


def as_bytes(data: str | bytes) -> bytes:
    """Return an exec frame as bytes without corrupting binary transfers."""
    return data.encode("utf-8") if isinstance(data, str) else data


def write_stdin_frames(exec_stream: ExecStream, source: BinaryIO, size: int) -> None:
    """Send exactly the byte count advertised to the upload command."""
    remaining = size
    while remaining:
        frame = source.read(min(remaining, _STDIN_FRAME_BYTES))
        if not frame:
            raise OSError(
                f"Short upload read: expected {size} bytes, read {size - remaining}"
            )
        exec_stream.write_stdin(frame)
        remaining -= len(frame)


class _OutputSink(Protocol):
    def write(self, data: bytes, /) -> object: ...


def _drain(exec_stream: ExecStream, stdout: _OutputSink, stderr: _OutputSink) -> None:
    if exec_stream.peek_stdout():
        stdout.write(as_bytes(exec_stream.read_stdout(timeout=0)))
    if exec_stream.peek_stderr():
        stderr.write(as_bytes(exec_stream.read_stderr(timeout=0)))


def _drain_output(
    exec_stream: ExecStream, stdout: _OutputSink, stderr: _OutputSink
) -> None:
    """Drain each channel as frames arrive and keep the websocket alive."""
    last_ping = time.monotonic()
    while exec_stream.is_open():
        exec_stream.update(timeout=1)
        _drain(exec_stream, stdout, stderr)
        now = time.monotonic()
        if now - last_ping >= _EXEC_KEEPALIVE_SEC and exec_stream.is_open():
            exec_stream.sock.ping()
            last_ping = now
    _drain(exec_stream, stdout, stderr)


def collect_output(
    exec_stream: ExecStream,
    *,
    stdout_sink: _OutputSink | None = None,
    stderr_sink: _OutputSink | None = None,
) -> tuple[bytes, bytes]:
    """Capture output only for channels without a sink."""
    stdout = stderr = None
    if stdout_sink is None:
        stdout = stdout_sink = io.BytesIO()
    if stderr_sink is None:
        stderr = stderr_sink = io.BytesIO()
    _drain_output(exec_stream, stdout_sink, stderr_sink)
    return (
        stdout.getvalue() if stdout is not None else b"",
        stderr.getvalue() if stderr is not None else b"",
    )


def return_code(exec_stream: ExecStream) -> int:
    """Read a completed stream's command status or report a transport failure."""
    try:
        code = exec_stream.returncode
    except (TypeError, KeyError, IndexError, ValueError) as error:
        raise KubernetesExecStreamClosedError(
            "exec stream closed without a readable exit status"
        ) from error
    if code is None:
        raise KubernetesExecStreamClosedError(
            "exec stream closed before the command reported its exit status"
        )
    return code


def _root_owned(member: tarfile.TarInfo) -> tarfile.TarInfo:
    member.uid = member.gid = 0
    member.uname = member.gname = "root"
    return member


def write_directory_archive(source: Path, target: BinaryIO) -> None:
    """Write directory entries for root-owned extraction in a trial pod."""
    with tarfile.open(fileobj=target, mode="w") as archive:
        for path in sorted(source.rglob("*")):
            archive.add(
                path,
                arcname=path.relative_to(source).as_posix(),
                recursive=False,
                filter=_root_owned,
            )


def decode_output(data: bytes) -> str:
    """Decode command output while preserving an observable replacement marker."""
    return data.decode("utf-8", errors="replace")
