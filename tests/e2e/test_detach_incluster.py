"""Run from a Kubernetes Job, not an admin kubeconfig.

Run ``uv sync --group dev`` before ``uv run --no-sync pytest -q
tests/e2e/test_detach_incluster.py --e2e-in-cluster``.
The Job must use the ``harbor-runner`` ServiceAccount by default, with permission
for pod create/get/delete and pod exec in its namespace. Set HARBOR_E2E_NAMESPACE
or HARBOR_E2E_SERVICE_ACCOUNT to override those defaults. HARBOR_E2E_IMAGE can
select another root-capable image with Bash, coreutils, util-linux, getent
and a nobody user.
Set HARBOR_E2E_RUNNER_POD_NAME from the Job pod's metadata.name to copy its
node selectors, affinity and tolerations to the test pod.
For the P1 timeout test, set HARBOR_E2E_P1_TIMEOUT=1 and HARBOR_E2E_IMAGE
to the published P1 agent image by digest.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shlex
import time
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from harbor.models.task.config import EnvironmentConfig
from harbor.models.trial.paths import TrialPaths
from kubernetes import client as k8s_client
from urllib3.exceptions import HTTPError

from harbor_kubernetes.environment import KubernetesApis, KubernetesEnvironment
from harbor_kubernetes.network_policy import SESSION_ID_ANNOTATION
from harbor_kubernetes.transport import (
    TIMEOUT_EXIT_CODE,
    TIMEOUT_KILL_AFTER_SEC,
    ExecStream,
    collect_output,
    return_code,
)

pytestmark = pytest.mark.e2e_in_cluster

_PROJECTED_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_LONG_SEC = 121
_SHORT_CLIENT_SEC = 10
_REQUEST_TIMEOUT = (5.0, 5.0)


@contextmanager
def _pod_request(operation: str) -> Generator[None]:
    try:
        yield
    except k8s_client.ApiException as error:
        raise RuntimeError(
            f"{operation}: Kubernetes API status {error.status}"
        ) from None
    except (HTTPError, OSError) as error:
        # A transport exception may show request headers in its repr or traceback.
        raise RuntimeError(
            f"{operation}: Kubernetes transport {type(error).__name__}"
        ) from None


def _owned_uid(pod: k8s_client.V1Pod, owner: str) -> str | None:
    metadata = pod.metadata
    if metadata and (metadata.annotations or {}).get(SESSION_ID_ANNOTATION) == owner:
        return metadata.uid
    return None


class _InClusterEnvironment(KubernetesEnvironment):
    def connect_from_pod(self) -> KubernetesApis:
        assert not self._uses_kubeconfig(), (
            "the cluster test must not use an admin kubeconfig"
        )
        return self._connect()


def _projected_subject() -> str:
    # Return only the identifier: never include the JWT in pytest assertions or errors.
    try:
        payload = (
            (_PROJECTED_ACCOUNT / "token").read_text(encoding="ascii").split(".")[1]
        )
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
        subject = claims["sub"]
    except (OSError, UnicodeError, ValueError, IndexError, KeyError, TypeError):
        raise RuntimeError(
            "cannot read the current pod's projected service account identity"
        ) from None
    if not isinstance(subject, str):
        raise RuntimeError("projected service account identity lacks a subject")
    return subject


@pytest.fixture
def harbor_runner_pod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[KubernetesEnvironment, KubernetesApis]]:
    image = os.environ.get("HARBOR_E2E_IMAGE", "ubuntu:24.04")
    if os.environ.get("HARBOR_E2E_P1_TIMEOUT") == "1" and not re.fullmatch(
        r"[^@\s]+@sha256:[0-9a-f]{64}", image
    ):
        pytest.fail(
            "Set HARBOR_E2E_IMAGE to the P1 agent's @sha256 digest (64 hex digits)."
        )
    runner_namespace = (
        (_PROJECTED_ACCOUNT / "namespace").read_text(encoding="ascii").strip()
    )
    service_account = os.environ.get("HARBOR_E2E_SERVICE_ACCOUNT", "harbor-runner")
    assert (
        _projected_subject()
        == f"system:serviceaccount:{runner_namespace}:{service_account}"
    )
    namespace = os.environ.get("HARBOR_E2E_NAMESPACE", runner_namespace)
    environment_dir = tmp_path / "environment"
    owner = f"harbor-detach-e2e-{uuid4().hex}"
    environment_dir.mkdir()
    environment = _InClusterEnvironment(
        environment_dir=environment_dir,
        environment_name="detached-e2e",
        session_id=owner,
        trial_paths=TrialPaths(trial_dir=tmp_path / "trial"),
        task_env_config=EnvironmentConfig(docker_image=image, cpus=1, memory_mb=256),
        namespace=namespace,
    )
    apis = environment.connect_from_pod()
    assert isinstance(apis.pods, k8s_client.CoreV1Api)
    core = apis.pods
    monkeypatch.setattr(environment, "_connected_apis", apis)
    manifest = environment.pod_manifest()
    if runner_name := os.environ.get("HARBOR_E2E_RUNNER_POD_NAME"):
        with _pod_request(f"Read runner pod {runner_namespace}/{runner_name}"):
            runner = core.read_namespaced_pod(
                runner_name, runner_namespace, _request_timeout=_REQUEST_TIMEOUT
            )
        assert runner.spec is not None and manifest.spec is not None
        manifest.spec.node_selector = runner.spec.node_selector
        manifest.spec.affinity = runner.spec.affinity
        manifest.spec.tolerations = runner.spec.tolerations
    # Create just this pod: no namespace, RBAC, policy, or other shared resource.
    name = environment.pod_name
    location = f"pod {namespace}/{name}"
    uid = None
    try:
        with _pod_request(f"Create {location}"):
            created = core.create_namespaced_pod(
                namespace, manifest, _request_timeout=_REQUEST_TIMEOUT
            )
        uid = _owned_uid(created, owner)
        assert uid is not None, f"create did not return the identity of {location}"
        deadline = time.monotonic() + 120
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                pytest.fail(f"{location} did not become ready with {image}")
            bound = min(_REQUEST_TIMEOUT[0], remaining / 2)
            with _pod_request(f"Read {location}"):
                pod = core.read_namespaced_pod(
                    name, namespace, _request_timeout=(bound, bound)
                )
            assert _owned_uid(pod, owner) == uid, f"{location} was replaced"
            status = pod.status
            if (
                status
                and status.phase == "Running"
                and any(
                    c.name == "main" and c.ready
                    for c in status.container_statuses or []
                )
            ):
                break
            if status and status.phase in {"Failed", "Succeeded"}:
                pytest.fail(f"{location} entered {status.phase} with {image}")
            time.sleep(1)
        yield environment, apis
    finally:
        # The API can commit the create before the caller receives its reply.
        # The annotation proves ownership and the UID precondition protects a
        # same-name replacement between this lookup and deletion.
        if uid is None:
            recovery_deadline = time.monotonic() + 5
            with _pod_request(f"Look up {location} after create failure"):
                while True:
                    try:
                        candidate = core.read_namespaced_pod(
                            name, namespace, _request_timeout=_REQUEST_TIMEOUT
                        )
                    except k8s_client.ApiException as error:
                        if error.status != 404:
                            raise
                        if time.monotonic() >= recovery_deadline:
                            break
                        time.sleep(0.2)
                    else:
                        uid = _owned_uid(candidate, owner)
                        break
        if uid is not None:
            with _pod_request(f"Delete {location}"):
                try:
                    core.delete_namespaced_pod(
                        name,
                        namespace,
                        body=k8s_client.V1DeleteOptions(
                            grace_period_seconds=0,
                            preconditions=k8s_client.V1Preconditions(uid=uid),
                        ),
                        _request_timeout=_REQUEST_TIMEOUT,
                    )
                except k8s_client.ApiException as error:
                    if error.status not in (404, 409):
                        raise


def _real_exec(
    apis: KubernetesApis,
    pod: str,
    namespace: str,
    argv: list[str],
    attempt_timeout_sec: float,
) -> ExecStream:
    bound = apis.open_exec_bounded
    assert bound is not None
    return bound(pod, namespace, argv, False, attempt_timeout_sec=attempt_timeout_sec)


def _remote(
    apis: KubernetesApis, environment: KubernetesEnvironment, script: str
) -> str:
    stream = _real_exec(
        apis,
        environment.pod_name,
        environment.namespace,
        ["timeout", "-k", "1", "5", "sh", "-ec", script],
        6,
    )
    try:
        stdout, stderr = collect_output(stream)
        assert return_code(stream) == 0, stderr.decode("utf-8", errors="replace")
        return stdout.decode("utf-8")
    finally:
        stream.close()


_CHILD = """
pid=$1; release=$2; saw_term=$3
trap 'touch "$saw_term"' TERM
printf '%s' "$$" > "$pid.tmp"
mv "$pid.tmp" "$pid"
until [ -e "$release" ]; do sleep 0.05; done
"""

_CHILD_GONE = r"""
parent=$(cat "$1")
child=$(cat "$2")
live() {
    record=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    case "${record##*) }" in
        [ZX]\ *) return 1 ;;
        *) return 0 ;;
    esac
}
for i in $(seq 20); do
    if ! live "$parent" && ! live "$child"; then exit 0; fi
    sleep 0.05
done
survived=0
if live "$parent"; then
    echo "parent shell PID $parent survived timeout or cleanup" >&2
    survived=1
fi
if live "$child"; then
    echo "child PID $child survived timeout or cleanup" >&2
    survived=1
fi
exit "$survived"
"""


def _command(prefix: str) -> str:
    child = shlex.join(
        [
            "bash",
            "-c",
            _CHILD,
            "stubborn-child",
            f"{prefix}.child",
            f"{prefix}.release",
            f"{prefix}.term",
        ]
    )
    return (
        f'printf "%s" "$$" > {prefix}.parent; {child} & wait "$!"; '
        'id -u; printf "completed\n"; printf "diagnostic\n" >&2; exit 23'
    )


async def test_detached_incluster_recovers_poll_and_kills_a_nonroot_group_at_deadline(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, apis = harbor_runner_pod
    complete = "/tmp/harbor-detach-finish"
    deadline = "/tmp/harbor-detach-timeout"
    status_attempts = 0
    interrupted = False
    released = False
    directories: list[str] = []

    def open_exec_bounded(
        pod: str,
        namespace: str,
        command: list[str],
        stdin: bool,
        *,
        attempt_timeout_sec: float,
    ) -> ExecStream:
        nonlocal interrupted, released, status_attempts
        assert not stdin
        stage = command[3] if len(command) >= 5 else ""
        if stage == "harbor-detach-start":
            directories.append(command[4])
        if stage != "harbor-detach-status":
            return _real_exec(apis, pod, namespace, command, attempt_timeout_sec)
        status_attempts += 1
        if len(directories) == 1 and not released:
            if not interrupted:
                _remote(
                    apis,
                    environment,
                    f'while [ ! -s {complete}.child ]; do sleep 0.05; done; kill -0 "$(cat {complete}.child)"',
                )
                websocket = _real_exec(
                    apis, pod, namespace, command, attempt_timeout_sec
                )
                websocket.close()  # Cut the real connection before reading status.
                interrupted = True
                return websocket
            _remote(apis, environment, f"touch {complete}.release")
            released = True
        return _real_exec(apis, pod, namespace, command, attempt_timeout_sec)

    monkeypatch.setattr(
        environment,
        "_connected_apis",
        KubernetesApis(
            apis.pods, apis.cilium_policies, apis.open_exec, open_exec_bounded
        ),
    )
    environment.DETACHED_START_TIMEOUT_SEC = 15
    expected_uid = int(_remote(apis, environment, "id -u nobody"))
    assert expected_uid > 0
    first = await asyncio.wait_for(
        environment.exec(_command(complete), user="nobody"), 40
    )
    assert interrupted and released and status_attempts >= 2
    assert (first.stdout, first.stderr, first.return_code) == (
        f"{expected_uid}\ncompleted\n",
        "diagnostic\n",
        23,
    )
    assert len(directories) == 1
    _remote(apis, environment, f"test ! -e {shlex.quote(directories[0])}")

    # Do not shorten the timeout in the pod: the client must kill the group.
    environment.EXEC_CLIENT_SLACK_SEC = (
        _SHORT_CLIENT_SEC - _LONG_SEC - TIMEOUT_KILL_AFTER_SEC
    )
    second = await asyncio.wait_for(
        environment.exec(_command(deadline), user="nobody", timeout_sec=_LONG_SEC), 40
    )
    assert (second.stdout, second.stderr, second.return_code) == (
        None,
        f"Command timed out after {_LONG_SEC} seconds",
        TIMEOUT_EXIT_CODE,
    )
    assert len(directories) == 2
    check_processes = shlex.join(
        [
            "sh",
            "-ec",
            _CHILD_GONE,
            "check-child",
            f"{deadline}.parent",
            f"{deadline}.child",
        ]
    )
    _remote(
        apis,
        environment,
        f"test -f {deadline}.term; {check_processes}; test ! -e {shlex.quote(directories[1])}",
    )


async def test_detached_incluster_matches_attached_nonroot_user_workdir_and_env(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis],
) -> None:
    environment, apis = harbor_runner_pod
    user = "nobody"
    expected_uid = int(_remote(apis, environment, "id -u nobody"))
    assert expected_uid > 0
    cwd = "/tmp/exec parity"
    value = "spaces and '$'"
    _remote(
        apis, environment, f"mkdir {shlex.quote(cwd)}; chmod 755 {shlex.quote(cwd)}"
    )
    command = (
        'printf "%s|%s|%s\n" "$PWD" "$GREETING" "$(id -u)"; printf "err\n" >&2; exit 19'
    )
    for timeout in (120, _LONG_SEC):
        result = await asyncio.wait_for(
            environment.exec(
                command,
                cwd=cwd,
                env={"GREETING": value},
                user=user,
                timeout_sec=timeout,
            ),
            30,
        )
        assert (result.stdout, result.stderr, result.return_code) == (
            f"{cwd}|{value}|{expected_uid}\n",
            "err\n",
            19,
        )


@pytest.mark.parametrize(
    ("command", "cwd"),
    [
        ("env | LC_ALL=C sort; umask; ulimit -a", "/tmp"),
        ("echo unreachable", "/root"),
    ],
    ids=["environment-and-limits", "unreadable-cwd"],
)
async def test_detached_incluster_keeps_the_attached_nonroot_environment_and_limits(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis],
    command: str,
    cwd: str,
) -> None:
    """A non-root detached command gets what the same attached command gets.

    The attached path switches user with ``su -s /bin/bash``: bash runs the
    cd/env wrapper, and su's PAM session sets variables and limits (on
    ubuntu:24.04: LANG, MAIL, PATH and the open-file limit). The detached path
    must give the same environment, limits, outputs and exit code, whatever the
    command's timeout.
    """
    environment, _ = harbor_runner_pod
    results = [
        await asyncio.wait_for(
            environment.exec(command, cwd=cwd, user="nobody", timeout_sec=timeout),
            30,
        )
        for timeout in (120, _LONG_SEC)
    ]
    attached, detached = results
    assert (detached.stdout, detached.stderr, detached.return_code) == (
        attached.stdout,
        attached.stderr,
        attached.return_code,
    )


@pytest.mark.skipif(
    os.environ.get("HARBOR_E2E_IMAGE") != "ubuntu:18.04",
    reason="set HARBOR_E2E_IMAGE=ubuntu:18.04 to run the legacy su test",
)
async def test_timed_attached_task_user_uses_legacy_su(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis],
) -> None:
    environment, apis = harbor_runner_pod
    nobody_uid = _remote(apis, environment, "id -u nobody")
    assert int(nobody_uid) > 0
    result = await environment.exec("id -u", user="nobody", timeout_sec=5)
    assert result.return_code == 0, result.stderr
    assert result.stdout == nobody_uid


_TERM_IGNORING_CHILD = r"""
trap '' TERM
printf '%s\n' "$$" > "$1.tmp"
mv -- "$1.tmp" "$1"
exec sleep 600
"""


@pytest.mark.skipif(
    os.environ.get("HARBOR_E2E_P1_TIMEOUT") != "1",
    reason="set HARBOR_E2E_P1_TIMEOUT=1 to run the P1 agent timeout proof",
)
@pytest.mark.parametrize("timeout", [5, _LONG_SEC], ids=["attached", "detached"])
async def test_p1_agent_timeout_kills_term_ignoring_processes(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis], timeout: int
) -> None:
    environment, apis = harbor_runner_pod
    prefix = f"/tmp/harbor-p1-timeout-{uuid4().hex}"
    parent_pid, child_pid = f"{prefix}.parent", f"{prefix}.child"
    child = shlex.join(["bash", "-ec", _TERM_IGNORING_CHILD, "child", child_pid])
    # The child inherits these redirects. It cannot keep the exec streams open.
    command = (
        "exec </dev/null >/dev/null 2>&1; trap '' TERM; "
        f'printf "%s\\n" "$$" > {shlex.quote(parent_pid)}; '
        f'{child} & wait "$!"'
    )
    result = await environment.exec(command, user=0, timeout_sec=timeout)
    await asyncio.sleep(15)
    check_processes = shlex.join(
        ["sh", "-ec", _CHILD_GONE, "check-child", parent_pid, child_pid]
    )
    pids = _remote(
        apis,
        environment,
        f"test -s {shlex.quote(child_pid)} || "
        + "{ echo 'child PID was not recorded' >&2; exit 1; }; "
        + f"{check_processes}; cat {shlex.quote(parent_pid)} {shlex.quote(child_pid)}",
    )
    parent, child = pids.splitlines()
    print(
        f"timeout={timeout}s: parent PID {parent} and child PID {child} not live "
        + f"after 15s, remote exit {result.return_code}"
    )
    assert result.return_code == 137, result.stderr


_P1_PROCESS_STATES = r"""
for path; do
    test -s "$path" || { echo "PID was not recorded: $path" >&2; exit 1; }
    pid=$(cat "$path")
    state=gone
    if record=$(cat "/proc/$pid/stat" 2>/dev/null); then
        case "${record##*) }" in
            [ZX]\ *) state=zombie ;;
            *) state=live ;;
        esac
    fi
    printf '%s %s\n' "$pid" "$state"
done
"""


@pytest.mark.skipif(
    os.environ.get("HARBOR_E2E_P1_TIMEOUT") != "1",
    reason="set HARBOR_E2E_P1_TIMEOUT=1 to run the P1 agent timeout proof",
)
@pytest.mark.parametrize(
    ("timeout", "times_out"),
    [(5, True), (_LONG_SEC, True), (_LONG_SEC, False)],
    ids=["attached", "detached", "detached-exit-0"],
)
async def test_p1_agent_task_user_timeout_and_normal_exit(
    harbor_runner_pod: tuple[KubernetesEnvironment, KubernetesApis],
    timeout: int,
    times_out: bool,
) -> None:
    environment, apis = harbor_runner_pod
    prefix = f"/tmp/harbor-p1-nobody-{uuid4().hex}"
    parent_pid, child_pid = f"{prefix}.parent", f"{prefix}.child"
    child = shlex.join(["bash", "-ec", _TERM_IGNORING_CHILD, "child", child_pid])
    finish = (
        'wait "$!"'
        if times_out
        else f"until [ -s {shlex.quote(child_pid)} ]; do sleep 0.05; done; exit 0"
    )
    command = (
        'id -u; exec </dev/null >/dev/null 2>&1; trap "" TERM; '
        + f'printf "%s\\n" "$$" > {shlex.quote(parent_pid)}; '
        + f"{child} & {finish}"
    )
    result = await environment.exec(command, user="nobody", timeout_sec=timeout)
    await asyncio.sleep(15)
    check_processes = shlex.join(
        ["sh", "-ec", _P1_PROCESS_STATES, "check-pids", parent_pid, child_pid]
    )
    states = _remote(apis, environment, check_processes).splitlines()
    print(
        f"nobody limit={timeout}s expected_timeout={times_out}: "
        + f"remote exit={result.return_code}, stdout={result.stdout!r}, "
        + f"stderr={result.stderr!r}; 15s later, shell and child: {states}"
    )
    _, parent_state = states[0].split()
    _, child_state = states[1].split()
    assert parent_state in {"gone", "zombie"}, states[0]
    if times_out:
        assert child_state in {"gone", "zombie"}, states[1]
        assert result.return_code in {124, 137}, result.stderr
    else:
        assert child_state == "live", states[1]
        assert result.return_code == 0, result.stderr
    nobody_uid = _remote(apis, environment, "id -u nobody").strip()
    assert int(nobody_uid) > 0 and (result.stdout or "").strip() == nobody_uid
