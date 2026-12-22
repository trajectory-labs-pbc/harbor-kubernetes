"""Resolve the pod's GNU tools before changing directory, user, or environment."""

import shlex
from typing import Final

from harbor_kubernetes.transport import TIMEOUT_KILL_AFTER_SEC

RESOLVE_GNU_COREUTIL: Final = r"""
resolve_gnu_coreutil() {
    for name in "$1" "gnu$1"; do
        candidate=$(command -v "$name") || continue
        case "$candidate" in /*) ;; *) candidate="${PWD%/}/$candidate" ;; esac
        [ -f "$candidate" ] && [ -x "$candidate" ] || continue
        { version=$(LC_ALL=C "$candidate" --version </dev/null); } 2>/dev/null || continue
        first_line=${version%%'
'*}
        case "$1:$first_line" in
            *'(GNU coreutils)'*|'dd:dd (coreutils) '*)
                printf '%s\n' "$candidate"
                return
                ;;
        esac
    done
    return 1
}
"""

REQUIRE_GNU_TIMEOUT: Final = (
    RESOLVE_GNU_COREUTIL
    + "unset gnu_timeout\n"
    + "gnu_timeout=$(resolve_gnu_coreutil timeout) || {\n"
    + "    printf '%s\\n' 'Task image requires GNU coreutils (timeout)' >&2\n"
    + "    exit 127\n"
    + "}\n"
)


# Linux exposes its monotonic boot-time clock in hundredths of a second.
_UPTIME_CLOCK: Final = r"""
to_centiseconds() {
    local seconds fraction
    seconds=${1%%.*}
    fraction=${1#"$seconds"}
    fraction=${fraction#.}00
    fraction=${fraction%"${fraction#??}"}
    _harbor_cs=$((seconds * 100 + 1$fraction - 100))
}

read_uptime() {
    local uptime idle
    IFS=' ' read -r uptime idle 2>/dev/null < /proc/uptime || return 1
    to_centiseconds "$uptime"
}
"""

PROC_STAT_READER: Final = r"""
read_process_stat() {
    local line last_line=
    # The name can contain newlines and ') '; the fields follow the last ') '.
    while IFS= read -r line; do last_line=$line; done 2>/dev/null < "$1"
    proc_stat_fields=${last_line##*) }
    [ -n "$proc_stat_fields" ]
}
"""


_TIMEOUT_WRAPPER: Final = shlex.quote(
    _UPTIME_CLOCK
    + PROC_STAT_READER
    + r"""
to_centiseconds "$3"
_harbor_deadline_cs=$(($2 + _harbor_cs))
received_term=
on_term() {
    if read_uptime && [ "$_harbor_cs" -ge "$_harbor_deadline_cs" ]; then
        received_term=1
        trap ':' TERM
    else
        # An early group TERM must end this wrapper by signal, not by exit 143.
        trap - TERM
        kill -s TERM "$$"
    fi
}
trap on_term TERM

# Wait asynchronously so the TERM trap runs promptly. Preserve stdin, and use
# GNU timeout to reset ignored INT and QUIT without starting a timer or group.
{
    exec "$4" --foreground 0 sh -c "$1" <&3 3<&- &
} 3<&0
wait "$!" 2>/dev/null
status=$?
[ -n "$received_term" ] || exit "$status"

live_group_member() {
    local group="$1" session="$2" path pid
    for path in /proc/[0-9]*/stat; do
        pid=${path%/stat}
        pid=${pid##*/}
        [ "$pid" != "$$" ] && [ "$pid" != "$group" ] || continue
        read_process_stat "$path" || continue
        set -- $proc_stat_fields
        case "$1" in Z|X) continue ;; esac
        [ "$3" = "$group" ] && [ "$4" = "$session" ] && return 0
    done
    return 1
}
if read_process_stat "/proc/$$/stat"; then
    set -- $proc_stat_fields
    # GNU timeout is the group leader; neither it nor this wrapper is task work.
    while live_group_member "$3" "$4"; do sleep 0.05; done
fi
exit "$status"
"""
)


def timed_command(
    script_word: str, timeout_word: str, timeout_sec: int, *, replace_shell: bool
) -> str:
    """Start GNU timeout from a pod clock sample taken before exec.

    The script and timeout words are shell expressions that each yield one argument.
    """
    return (
        _UPTIME_CLOCK
        + "read_uptime || { printf '%s\\n' 'Cannot read /proc/uptime' >&2; exit 1; }\n"
        + ("exec " if replace_shell else "")
        + f"{timeout_word} -k {TIMEOUT_KILL_AFTER_SEC} {timeout_sec} "
        + f'sh -c {_TIMEOUT_WRAPPER} sh {script_word} "$_harbor_cs" '
        + f"{timeout_sec} {timeout_word}"
    )
