"""The single-use launch protocol and runner for detached Kubernetes exec."""

from __future__ import annotations

import asyncio
import logging
import shlex
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from typing import BinaryIO, Final, Protocol, final
from uuid import uuid4

from harbor.environments.base import ExecResult
from kubernetes import client as k8s_client
from urllib3.exceptions import HTTPError
from websocket import (
    WebSocketAddressException,
    WebSocketConnectionClosedException,
    WebSocketTimeoutException,
)

from harbor_kubernetes._async_work import run_file_work, shield_and_finish
from harbor_kubernetes._coreutils import (
    PROC_STAT_READER,
    RESOLVE_GNU_COREUTIL,
    timed_command,
)
from harbor_kubernetes.transport import (
    KubernetesExecStreamClosedError,
    KubernetesPodGoneError,
    decode_output,
)

_PERMIT_LOST: Final = 46
_STATE_MISSING: Final = 47
_STAT_FAILED: Final = 48
_GNU_PREFLIGHT_REJECTED: Final = 49
_GNU_PREFLIGHT_REPLY: Final = "missing-gnu"
_READ_BYTES: Final = 4 * 1024 * 1024
_RUNTIME_ROOT: Final = "/run"
_STATE_DIR_NAME: Final = "harbor-kubernetes"
STATE_ROOT: Final = f"{_RUNTIME_ROOT}/{_STATE_DIR_NAME}"
_LOG = logging.getLogger(__name__)

PATH_ASSIGNMENTS: Final = (
    f"system_root=/\nruntime_root={_RUNTIME_ROOT}\ntrusted_uid=0\n"
)
_MISSING = r"""
missing() { printf 'Detached exec requires %s in the task image\n' "$1" >&2; exit "${2:-1}"; }
"""

# Only prepare can create the shared root. No stage follows a symlink or walks
# through an ancestor writable by the task user.
_PATHS = (
    PATH_ASSIGNMENTS
    + f"permit_lost={_PERMIT_LOST}\nstate_missing={_STATE_MISSING}\n"
    + f"stat_failed={_STAT_FAILED}\n"
    + f'state_root="$runtime_root/{_STATE_DIR_NAME}"\n'
    + r"""
directory=$1
permit="$directory.permit"
receiver="$directory.receiver"

present() { [ -L "$1" ] || [ -e "$1" ]; }
unsafe() { printf 'Unsafe detached exec state path: %s\n' "$1" >&2; exit 1; }

ancestor() {
    [ ! -L "$1" ] && [ -d "$1" ] || unsafe "$1"
    owner_mode=$("$gnu_stat" -c '%u %a' -- "$1" 2>/dev/null) || missing 'stat -c' "$stat_failed"
    mode=${owner_mode#* }
    case "$mode" in ''|*[!0-7]*) missing 'stat -c' ;; esac
    [ "${owner_mode%% *}" = "$trusted_uid" ] && [ "$((0$mode & 022))" -eq 0 ] || unsafe "$1"
}

valid_private_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] &&
        [ "$("$gnu_stat" -c '%u %a' -- "$1" 2>/dev/null)" = "$trusted_uid 700" ]
}

private_dir() {
    valid_private_dir "$1" && return 0
    present "$1" || return "$state_missing"
    # The lease can rename a valid permit into place after the first check.
    valid_private_dir "$1" && return 0
    present "$1" && unsafe "$1"
    return "$state_missing"
}

require_state() {
    private_dir "$1" || {
        printf 'Detached exec state directory disappeared: %s\n' "$1" >&2
        exit "$state_missing"
    }
}

ancestor "$system_root"
if ! present "$runtime_root"; then
    printf 'Detached exec runtime directory is missing: %s. Provide a root-writable directory at this path.\n' "$runtime_root" >&2
    exit 1
fi
ancestor "$runtime_root"
[ "${directory%/*}" = "$state_root" ] || unsafe "$directory"
case "${directory##*/}" in harbor-exec-*) ;; *) unsafe "$directory" ;; esac
"""
)
_REQUIRE_ROOT = _PATHS + 'require_state "$state_root"\n'
_EXISTING_ROOT = _MISSING + "gnu_stat=$2\n" + _REQUIRE_ROOT

SU_SESSION_COMMAND_PROBE: Final = r"""
su_supports_session_command() {
    # Exercise option parsing and exit through help, without opening a PAM session.
    local help
    help=$(LC_ALL=C su --session-command=: --help 2>/dev/null) || return 1
    case "$help" in *--session-command*) return 0 ;; esac
    return 1
}
"""

_PROBE = (
    _MISSING
    + SU_SESSION_COMMAND_PROBE
    + r"""
cd -- "$1" || exit
setsid -f --wait sh -c 'exit 23' >/dev/null 2>&1
[ "$?" -eq 23 ] || missing 'setsid --wait'
(
    flock -x -w 0 -E 42 8 || exit
    flock -x -w 0 -E 42 9
    [ "$?" -eq 42 ]
) 8>lock 9>lock 2>/dev/null || missing 'flock -E/-w'
printf 1234 > source || exit
[ "$("$3" if=source bs=4 iflag=count_bytes count=2 status=none 2>/dev/null)" = 12 ] ||
    missing 'dd iflag=count_bytes'
[ "$("$4" -c '%s' source 2>/dev/null)" = 4 ] || missing 'stat -c'
mkdir target-dir || exit
if mv -T -- source target-dir 2>/dev/null; then
    missing 'mv -T'
fi
mv -T -- source destination 2>/dev/null && [ -f destination ] || missing 'mv -T'
if [ "$2" = yes ]; then
    su_supports_session_command || missing 'su --session-command'
fi
"""
)

_PREPARE = (
    _MISSING
    + RESOLVE_GNU_COREUTIL
    + f"""
missing_gnu() {{
    printf '%s\\n' '{_GNU_PREFLIGHT_REPLY}'
    missing "GNU coreutils ($1)" {_GNU_PREFLIGHT_REJECTED}
}}
gnu_timeout=$(resolve_gnu_coreutil timeout) || missing_gnu timeout
gnu_dd=$(resolve_gnu_coreutil dd) || missing_gnu dd
gnu_stat=$(resolve_gnu_coreutil stat) || missing_gnu stat
"""
    + _PATHS
    + r"""
umask 077
if ! present "$state_root"; then
    mkdir -m 700 -- "$state_root" 2>/dev/null || present "$state_root" || {
        printf 'Could not create detached exec state directory: %s. Check that the main container runs as root and its runtime directory is writable.\n' "$state_root" >&2
        exit 1
    }
fi
# Some filesystems propagate setgid even when mkdir requests ordinary mode bits.
# Normalize only a trusted, already-private directory in the reserved location.
if [ ! -L "$state_root" ] && [ -d "$state_root" ] &&
    [ "$("$gnu_stat" -c '%u %a' -- "$state_root" 2>/dev/null)" = "$trusted_uid 2700" ]; then
    chmod g-s -- "$state_root" || exit
fi
require_state "$state_root"
probe=$(mktemp -d -- "$state_root/.probe-XXXXXXXX") || exit
trap 'rm -rf -- "$probe"' 0
"$gnu_timeout" "$4" sh -c "$5" harbor-detach-probe "$probe" "$3" "$gnu_dd" "$gnu_stat" || exit

# This session can create a permit even after an unobserved prepare call. It
# exits shortly after start consumes it or cleanup revokes it. It never removes
# anything but the permit it created.
setsid sh -c '
    staged=$(mktemp -d -- "${1%/*}/.permit-XXXXXXXX") || exit
    if ! chmod g-s -- "$staged" || ! mv -T -- "$staged" "$1"; then
        rmdir -- "$staged" 2>/dev/null || :
        exit 1
    fi
    "$3" "$2" sh -c '\''while [ -d "$1" ]; do sleep 0.05; done'\'' sh "$1"
    rmdir -- "$1" 2>/dev/null || :
' harbor-detach-permit "$permit" "$2" "$gnu_timeout" </dev/null >/dev/null 2>&1 &
lease=$!
until private_dir "$permit"; do
    kill -0 "$lease" 2>/dev/null || { echo 'Could not prepare detached launch permit' >&2; exit 1; }
    sleep 0.01
done
printf '%s\000' "$gnu_timeout" "$gnu_dd" "$gnu_stat"
"""
)

_START = (
    _EXISTING_ROOT
    + r"""
no_permit() {
    echo 'Detached exec launch permit is missing or revoked' >&2
    exit "$permit_lost"
}
private_dir "$permit" || no_permit
workdir=$PWD
mask=$(umask)
umask 077
mkdir -m 700 -- "$directory" && chmod g-s -- "$directory" || exit
require_state "$directory"
cd -- "$directory" || exit
(
    flock -x -w 1 9 || exit
    require_state "$directory"
    # Rename consumes the permit atomically against revocation. Keep the empty
    # directory as proof of the receiving container even if command state is lost.
    present "$receiver" && unsafe "$receiver"
    if ! mv -T -- "$permit" "$receiver" 2>/dev/null; then
        rm -rf -- "$directory"
        no_permit
    fi
    : > stdin || exit
    setsid sh -c "$3" harbor-detach-supervisor "$4" "$5" "$workdir" "$mask" "$gnu_stat" \
        < stdin > supervisor.stderr 2>&1 9>&- &
) 9>>lock
"""
)

_SUPERVISOR = r"""
exec 8>alive
flock -x 8 || exit
setsid --wait sh -c "$1" harbor-detach-group "$2" "$3" "$4" 8>&-
code=$?
{
    printf '%s\n' "$code" &&
    "$5" -c '%s' stdout stderr
} > status.tmp && mv -T -- status.tmp status
"""

# The leader may change its executable name; its session and group must match.
_GROUP_IDENTITY = (
    PROC_STAT_READER
    + r"""
valid_pgid() { case "$1" in ''|0*|1|*[!0-9]*) return 1 ;; esac; }
group_member_start_time() {
    local pid="$1" pgid="$2"
    read_process_stat "/proc/$pid/stat" || return 1
    set -- $proc_stat_fields
    [ "$3" = "$pgid" ] && [ "$4" = "$pgid" ] || return 1
    case "${20}" in ''|*[!0-9]*) return 1 ;; esac
    member_start_time=${20}
}
leader_start_time() {
    valid_pgid "$1" && group_member_start_time "$1" "$1" || return 1
    printf '%s\n' "$member_start_time"
}
leader_matches() {
    group_member_start_time "$1" "$1" && [ "$member_start_time" = "$2" ]
}
"""
)

_GROUP = (
    _GROUP_IDENTITY
    + r"""
# Only the command's group can be signalled. It publishes under the same lock
# that cancel uses to revoke stdin before the task command can run.
(
    flock -x 9 || exit
    [ -f stdin ] || exit 1
    start_time=$(leader_start_time "$$") || exit
    : > stdout && : > stderr &&
        printf '%s %s\n' "$$" "$start_time" > started.tmp && mv -T -- started.tmp started
) 9>>lock || exit
exec < stdin > stdout 2> stderr
cd -- "$2" && umask "$3" && exec sh -c "$1"
"""
)

_STATUS = (
    _EXISTING_ROOT
    + r"""
require_state "$directory"
cd -- "$directory" || exit
if [ -f started ]; then
    cat -- started || exit
    if [ -f status ]; then
        cat -- status
    elif flock -s -n -E 42 8 8<alive; then
        # The supervisor may have published status after the first check.
        if [ -f status ]; then
            cat -- status
        else
            echo 'Detached exec supervisor exited without publishing status' >&2
            head -c 65536 -- supervisor.stderr >&2
            printf 'failed\n'
        fi
    else
        [ "$?" -eq 42 ] || exit 1
        printf 'running\n'
    fi
elif [ -f supervisor.stderr ]; then
    head -c 65536 -- supervisor.stderr >&2
fi
"""
)

_READ = (
    _EXISTING_ROOT
    + r"""
require_state "$directory"
cd -- "$directory" || exit
if [ "$6" -ne 0 ]; then
    "$3" if=stdout bs="$4" skip="$5" iflag=count_bytes count="$6" status=none || exit
fi
if [ "$7" -ne 0 ]; then
    "$3" if=stderr bs="$4" skip="$5" iflag=count_bytes count="$7" status=none >&2
fi
"""
)

_REVOKE = r"""
if private_dir "$permit"; then
    rmdir -- "$permit" 2>/dev/null || ! present "$permit" || exit 1
fi
"""

_REVOKE_UNCONFIRMED = (
    _EXISTING_ROOT
    + _REVOKE
    + r"""
if private_dir "$directory"; then
    cd -- "$directory" || exit
    umask 077
    (
        flock -x -w 1 9 || {
            lock_status=$?
            printf 'could not acquire launch lock\n' >&2
            exit "$lock_status"
        }
        rm -f -- stdin || exit
        if present started; then
            private_dir "$receiver" || unsafe "$receiver"
            [ ! -L started ] && [ -f started ] || unsafe "$directory/started"
            # Even an empty mark file must give Python something to reject.
            cat -- started && printf '\n'
        fi
    ) 9>>lock
fi
"""
)

# Once the runner has the mark, neither signal needs the launch or output state.
_CANCEL_CONFIRMED = (
    "exec bash -c "
    + shlex.quote(
        _GROUP_IDENTITY
        + r"""
signal_group() {
    kill -s "$1" -- "-$pgid" 2>/dev/null || :
}

group_matches() {
    local member pid
    leader_matches "$pgid" "$start_time" && return 0
    [ ! -e "/proc/$pgid" ] || return 1
    for member; do
        pid=${member%:*}
        [ "$pid" != "$member" ] || continue
        if valid_pgid "$pid" && group_member_start_time "$pid" "$pgid" &&
           [ "$member_start_time" = "${member#*:}" ] && [ ! -e "/proc/$pgid" ]; then
            return 0
        fi
    done
    return 1
}

snapshot_members() {
    local path pid
    for path in /proc/[0-9]*/stat; do
        pid=${path%/stat}
        pid=${pid##*/}
        if [ "$pid" != "$pgid" ] && group_member_start_time "$pid" "$pgid"; then
            printf '%s:%s\n' "$pid" "$member_start_time"
        fi
    done
}

action=$1
pgid=$2
start_time=$3
shift 3
valid_pgid "$pgid" || exit 1
case "$start_time" in ''|*[!0-9]*) exit 1 ;; esac

case "$action" in
    snapshot|TERM)
        group_matches "$@" || exit 0
        members=$(snapshot_members)
        group_matches "$@" || exit 0
        if [ "$action" = TERM ]; then
            signal_group TERM
        fi
        printf '%s' "$members"
        ;;
    KILL)
        if group_matches "$@"; then
            signal_group KILL
        fi
        ;;
    *) exit 1 ;;
esac
"""
    )
    + ' "$0" "$@"'
)


_CLEANUP = (
    _MISSING
    + RESOLVE_GNU_COREUTIL
    + r"""
gnu_stat=$2
# A lost prepare reply may still have created a permit. Only stat is needed
# to revoke it; if it cannot be verified, the lease will expire on its own.
if [ -z "$gnu_stat" ]; then
    gnu_stat=$(resolve_gnu_coreutil stat) || missing 'GNU coreutils (stat)'
fi
"""
    + _REQUIRE_ROOT
    + _REVOKE
    + r"""
if private_dir "$directory"; then
    cd -- "$directory" || exit
    umask 077
    (flock -x -w 1 9 && rm -rf -- "$directory") 9>>lock || exit
fi
if private_dir "$receiver"; then
    rmdir -- "$receiver" 2>/dev/null || ! present "$receiver" || exit 1
fi
"""
)


class _StateMissingError(RuntimeError):
    pass


class _PermitLostError(RuntimeError):
    pass


class _StatFailedError(RuntimeError):
    pass


class _GnuPreflightError(RuntimeError):
    pass


_ATTEMPT_ERRORS = (
    OSError,
    HTTPError,
    WebSocketAddressException,
    WebSocketConnectionClosedException,
    WebSocketTimeoutException,
    KubernetesExecStreamClosedError,
    k8s_client.ApiException,
)


def _is_transient(error: Exception) -> bool:
    if isinstance(error, k8s_client.ApiException):
        status = error.status
        return status in (0, 408, 429) or (status is not None and 500 <= status < 600)
    return isinstance(error, _ATTEMPT_ERRORS)


class RunExec(Protocol):
    async def __call__(
        self,
        argv: list[str],
        *,
        attempt_timeout_sec: float,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> tuple[int, bytes, bytes]: ...


type ContainerIdentity = tuple[str, str]
type _Response = tuple[bytes, bytes]
type _Completion = tuple[int, int, int]


@dataclass(frozen=True)
class DetachedTiming:
    attempt_sec: float
    start_sec: float
    poll_sec: float
    grace_sec: float
    permit_sec: float
    outage_sec: float
    backoff_sec: float
    max_backoff_sec: float


@dataclass(frozen=True)
class _GnuTools:
    timeout: str
    dd: str
    stat: str

    @classmethod
    def from_prepare(cls, reply: bytes) -> _GnuTools:
        try:
            timeout, dd, stat, end = reply.decode().split("\0")
            if end or not all(path.startswith("/") for path in (timeout, dd, stat)):
                raise ValueError
        except ValueError as error:
            raise RuntimeError(
                "Detached exec prepare returned invalid tool paths"
            ) from error
        return cls(timeout, dd, stat)


@dataclass(frozen=True)
class _Group:
    pgid: int
    start_time: int

    @classmethod
    def from_mark(cls, mark: bytes) -> _Group:
        pgid, start_time = map(int, mark.split())
        if pgid <= 1 or start_time < 0:
            raise RuntimeError("Detached exec published an invalid process group")
        return cls(pgid, start_time)


def _member_proofs(reply: bytes) -> tuple[str, ...]:
    proofs: list[str] = []
    for token in reply.splitlines():
        pid, _, start_time = token.partition(b":")
        if (
            pid.isdigit()
            and not pid.startswith(b"0")
            and pid != b"1"
            and start_time.isdigit()
        ):
            proofs.append(token.decode("ascii"))
    return tuple(proofs)


def _decode_files(stdout: BinaryIO, stderr: BinaryIO) -> tuple[str, str]:
    stdout.seek(0)
    stderr.seek(0)
    return decode_output(stdout.read()), decode_output(stderr.read())


@final
class DetachedExec:
    """One command. The caller supplies transport and reads the container identity."""

    def __init__(
        self,
        run: RunExec,
        read_identity: Callable[[float], Awaitable[ContainerIdentity]],
        timing: DetachedTiming,
        *,
        pod_label: str,
    ) -> None:
        self._run = run
        self._read_identity = read_identity
        self._timing = timing
        self._pod_label = pod_label
        self._identity: ContainerIdentity | None = None
        self._directory = f"{STATE_ROOT}/harbor-exec-{uuid4().hex}"
        self._group: _Group | None = None

    def _attempt(self, deadline: float | None) -> float:
        if deadline is None:
            return self._timing.attempt_sec
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise TimeoutError
        return min(remaining, self._timing.attempt_sec)

    async def _verify_identity(self, deadline: float | None) -> None:
        if await self._read_identity(self._attempt(deadline)) != self._identity:
            raise KubernetesPodGoneError(
                f"Pod {self._pod_label} or its main container was replaced"
            )

    async def _exchange(
        self,
        deadline: float | None,
        stage: str,
        script: str,
        *args: str,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> _Response:
        stderr_offset = stderr_sink.tell() if stderr_sink is not None else 0
        code, stdout, stderr = await self._run(
            ["sh", "-c", script, f"harbor-detach-{stage}", *args],
            stdout_sink=stdout_sink,
            stderr_sink=stderr_sink,
            attempt_timeout_sec=self._attempt(deadline),
        )
        if code == _STATE_MISSING:
            raise _StateMissingError(
                f"Detached exec state directory disappeared: {self._directory}"
            )
        if code:
            error: type[RuntimeError]
            if code == _PERMIT_LOST:
                error = _PermitLostError
            elif code == _STAT_FAILED:
                error = _StatFailedError
                if stderr_sink is not None and not stderr:
                    stderr_sink.seek(stderr_offset)
                    stderr = stderr_sink.read()
            elif (
                code == _GNU_PREFLIGHT_REJECTED
                and stage == "prepare"
                and stdout == f"{_GNU_PREFLIGHT_REPLY}\n".encode()
            ):
                # A later helper can return the same status, but not this reply.
                error = _GnuPreflightError
            else:
                error = RuntimeError
            raise error(
                f"Detached exec {stage} failed (exit {code}): {decode_output(stderr).strip()}"
            )
        return stdout, stderr

    async def _checked_exchange(
        self,
        deadline: float | None,
        stage: str,
        script: str,
        *args: str,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> _Response:
        await self._verify_identity(deadline)
        try:
            return await self._exchange(
                deadline,
                stage,
                script,
                *args,
                stdout_sink=stdout_sink,
                stderr_sink=stderr_sink,
            )
        except (_StateMissingError, _StatFailedError):
            # The exec can land on a new container after an earlier GET.
            await self._verify_identity(deadline)
            raise

    def _record_status(self, stdout: bytes, stderr: bytes) -> _Completion | None:
        mark, _, status = stdout.partition(b"\n")
        group = _Group.from_mark(mark)
        if self._group is not None and self._group != group:
            raise RuntimeError("Detached exec process group changed")
        self._group = group
        if status == b"running\n":
            return None
        if status == b"failed\n":
            raise RuntimeError(
                f"Detached exec status failed: {decode_output(stderr).strip()}"
            )
        code, stdout_size, stderr_size = map(int, status.split())
        if min(stdout_size, stderr_size) < 0:
            raise RuntimeError("Detached exec published an invalid output size")
        return code, stdout_size, stderr_size

    async def _send_start(
        self, script: str, deadline: float, tools: _GnuTools
    ) -> Exception | None:
        try:
            await self._exchange(
                deadline,
                "start",
                _START,
                self._directory,
                tools.stat,
                _SUPERVISOR,
                _GROUP,
                script,
            )
        except (_PermitLostError, _StateMissingError, _StatFailedError):
            # Refresh identity on receiver rejection: the pod can change
            # between the GET and the exec.
            await self._verify_identity(deadline)
            raise
        except Exception as error:
            if not _is_transient(error):
                raise
            return error
        return None

    async def _wait_started(
        self,
        start_end: float,
        attempt_end: float,
        start_error: Exception | None,
        stat_path: str,
    ) -> _Completion | None:
        diagnostic = b""
        last_error = start_error
        try:
            async with asyncio.timeout_at(start_end):
                while True:
                    try:
                        stdout, stderr = await self._checked_exchange(
                            attempt_end, "status", _STATUS, self._directory, stat_path
                        )
                    except _StateMissingError:
                        if start_error is None:
                            raise
                    except Exception as error:
                        if not _is_transient(error):
                            raise
                        if start_error is None:
                            last_error = error
                    else:
                        if stdout:
                            return self._record_status(stdout, stderr)
                        if stderr:
                            diagnostic = stderr
                    await asyncio.sleep(self._timing.poll_sec)
        except TimeoutError:
            detail = decode_output(diagnostic).strip() or "(no output)"
            raise RuntimeError(
                f"Detached exec did not publish its start mark; supervisor.stderr: {detail}"
            ) from last_error

    async def _retry(
        self,
        deadline: float | None,
        stage: str,
        script: str,
        *args: str,
        outage_sec: float | None = None,
        outage_from_first_failure: bool = False,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
    ) -> _Response:
        budget = self._timing.outage_sec if outage_sec is None else outage_sec
        loop = asyncio.get_running_loop()
        # Output streams have their own frame timeout. An outage limits when
        # we can retry a failed read, not how long a responsive one can run.
        outage_end = None if outage_from_first_failure else loop.time() + budget
        attempt_end = deadline
        if outage_end is not None and (deadline is None or outage_end < deadline):
            attempt_end = outage_end
        pause = self._timing.backoff_sec
        sinks = [
            (sink, sink.tell())
            for sink in (stdout_sink, stderr_sink)
            if sink is not None
        ]
        last_error: Exception | None = None
        try:
            async with asyncio.timeout_at(outage_end):
                while True:
                    try:
                        return await self._checked_exchange(
                            attempt_end,
                            stage,
                            script,
                            *args,
                            stdout_sink=stdout_sink,
                            stderr_sink=stderr_sink,
                        )
                    except Exception as error:
                        if not _is_transient(error):
                            raise
                        last_error = error
                        for sink, offset in sinks:
                            sink.seek(offset)
                            sink.truncate()
                    if outage_end is None:
                        outage_end = loop.time() + budget
                    await asyncio.sleep(min(pause, max(0, outage_end - loop.time())))
                    if loop.time() >= outage_end:
                        raise TimeoutError
                    pause = min(2 * pause, self._timing.max_backoff_sec)
        except TimeoutError as error:
            raise RuntimeError(f"Lost detached exec {stage} during an outage") from (
                last_error or error
            )

    async def _wait_completed(
        self, deadline: float | None, stat_path: str
    ) -> _Completion:
        while True:
            await asyncio.sleep(self._timing.poll_sec)
            stdout, stderr = await self._retry(
                deadline, "status", _STATUS, self._directory, stat_path
            )
            if not stdout:
                raise RuntimeError("Detached exec lost its start mark")
            completion = self._record_status(stdout, stderr)
            if completion is not None:
                return completion

    async def _read_output(
        self,
        deadline: float | None,
        stdout_size: int,
        stderr_size: int,
        tools: _GnuTools,
    ) -> tuple[str, str]:
        size = max(stdout_size, stderr_size)
        if not size:
            return "", ""
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            for offset in range(0, size, _READ_BYTES):
                await self._retry(
                    deadline,
                    "read",
                    _READ,
                    self._directory,
                    tools.stat,
                    tools.dd,
                    str(_READ_BYTES),
                    str(offset // _READ_BYTES),
                    str(max(0, min(_READ_BYTES, stdout_size - offset))),
                    str(max(0, min(_READ_BYTES, stderr_size - offset))),
                    outage_from_first_failure=True,
                    stdout_sink=stdout,
                    stderr_sink=stderr,
                )
            if (stdout.tell(), stderr.tell()) != (stdout_size, stderr_size):
                raise RuntimeError(
                    "Detached exec output did not match its recorded size"
                )
            return await run_file_work(partial(_decode_files, stdout, stderr))

    async def _cleanup(self, *, cancel: bool, stat_path: str) -> None:
        # Give each operation a fresh budget even if the caller's deadline expired.
        budget = 2 * self._timing.attempt_sec

        async def best_effort(stage: str, script: str, *args: str) -> bytes:
            try:
                stdout, _ = await self._retry(
                    None, stage, script, *args, outage_sec=budget
                )
            except KubernetesPodGoneError:
                raise
            except _StateMissingError:
                return b""
            except (RuntimeError, *_ATTEMPT_ERRORS) as error:
                _LOG.warning(
                    "Could not %s detached exec %s: %s", stage, self._directory, error
                )
                return b""
            return stdout

        try:
            if cancel:
                group = self._group
                if group is None:
                    try:
                        mark, _ = await self._retry(
                            None,
                            "cancel",
                            _REVOKE_UNCONFIRMED,
                            self._directory,
                            stat_path,
                            outage_sec=budget,
                        )
                        if mark:
                            group = _Group.from_mark(mark)
                    except KubernetesPodGoneError:
                        raise
                    except (ValueError, RuntimeError, *_ATTEMPT_ERRORS) as error:
                        _LOG.warning(
                            "Could not confirm detached exec start mark for %s: %s",
                            self._directory,
                            error,
                        )
                        return
                if group is not None:
                    proof = (str(group.pgid), str(group.start_time))
                    # The TERM exec refreshes the snapshot. Keep an earlier
                    # copy in case TERM runs but its exec reply is lost.
                    backup = await best_effort(
                        "signal", _CANCEL_CONFIRMED, "snapshot", *proof
                    )
                    backup_members = _member_proofs(backup)
                    fresh = await best_effort(
                        "signal",
                        _CANCEL_CONFIRMED,
                        "TERM",
                        *proof,
                        *backup_members,
                    )
                    await asyncio.sleep(self._timing.grace_sec)
                    members = dict.fromkeys((*_member_proofs(fresh), *backup_members))
                    await best_effort(
                        "signal",
                        _CANCEL_CONFIRMED,
                        "KILL",
                        *proof,
                        *members,
                    )
            await best_effort("cleanup", _CLEANUP, self._directory, stat_path)
        except KubernetesPodGoneError:
            # A replacement has none of this invocation's state. In particular,
            # losing the pod here must not discard an already complete result.
            pass

    async def run(
        self,
        script: str,
        *,
        needs_su: bool,
        deadline: asyncio.Timeout,
        timeout_sec: int | None = None,
    ) -> ExecResult:
        start_attempted = False
        complete = False
        prepare_rejected = False
        tools: _GnuTools | None = None
        loop = asyncio.get_running_loop()
        try:
            async with deadline:
                end = deadline.when()
                self._identity = await self._read_identity(self._attempt(end))
                prepared, _ = await self._exchange(
                    end,
                    "prepare",
                    _PREPARE,
                    self._directory,
                    str(self._timing.permit_sec),
                    "yes" if needs_su else "no",
                    str(self._timing.attempt_sec),
                    _PROBE,
                )
                tools = _GnuTools.from_prepare(prepared)
                if timeout_sec is not None:
                    # GNU timeout becomes the existing group leader.
                    script = timed_command(
                        shlex.quote(script),
                        shlex.quote(tools.timeout),
                        timeout_sec,
                        replace_shell=True,
                    )
                start_end = loop.time() + self._timing.start_sec
                start_bound = start_end if end is None else min(start_end, end)
                # A failed GET has not sent start. Never take it for a lost reply.
                await self._verify_identity(start_bound)
                start_attempted = True
                start_error = await self._send_start(script, start_bound, tools)
                completion = await self._wait_started(
                    start_end, start_bound, start_error, tools.stat
                )
                if completion is None:
                    completion = await self._wait_completed(end, tools.stat)
                code, stdout_size, stderr_size = completion
                stdout, stderr = await self._read_output(
                    end, stdout_size, stderr_size, tools
                )
                complete = True
                return ExecResult(stdout=stdout, stderr=stderr, return_code=code)
        except _GnuPreflightError:
            prepare_rejected = True
            raise
        except KubernetesPodGoneError:
            self._identity = None
            raise
        finally:
            if self._identity is not None and not prepare_rejected:
                await shield_and_finish(
                    self._cleanup(
                        cancel=start_attempted and not complete,
                        stat_path=tools.stat if tools is not None else "",
                    )
                )
