"""The Kubernetes environment's pod lifecycle, exec and transfer, and network-policy behavior."""

from __future__ import annotations

import errno
import json
import os
import pwd
import stat
import subprocess
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import override

import pytest
from harbor.models.task.config import NetworkMode, NetworkPolicy
from harbor.models.trial.config import ServiceVolumeConfig
from kubernetes import client as k8s_client
from kubernetes import config as k8s_config

from harbor_kubernetes.environment import (
    KubernetesApis,
    KubernetesEnvironment,
    KubernetesPodGoneError,
)
from harbor_kubernetes.network_policy import SESSION_ID_ANNOTATION, SESSION_LABEL
from harbor_kubernetes.testing import IMAGE as _IMAGE
from harbor_kubernetes.testing import NAMESPACE as _NAMESPACE
from harbor_kubernetes.testing import POD as _POD
from harbor_kubernetes.testing import POD_UID as _POD_UID
from harbor_kubernetes.testing import POLICY as _POLICY
from harbor_kubernetes.testing import SESSION as _SESSION
from harbor_kubernetes.testing import FakeCluster, FakeExecStream, fake_environment
from harbor_kubernetes.testing import network_policy as _policy


def _environment(
    tmp_path: Path,
    cluster: FakeCluster,
    *,
    baseline: NetworkMode = NetworkMode.ALLOWLIST,
    phase: NetworkMode = NetworkMode.NO_NETWORK,
    pod_labels: dict[str, str] | None = None,
    runtime_class_name: str | None = None,
    annotations: dict[str, str] | None = None,
    docker_image: str | None = _IMAGE,
    workdir: Path | None = None,
    mounts: list[ServiceVolumeConfig] | None = None,
    ephemeral_storage_request: str | None = None,
    ephemeral_storage_limit: str | None = None,
    allow_public_network: bool = True,
    cluster_dns_ip: str | None = None,
) -> KubernetesEnvironment:
    return fake_environment(
        KubernetesEnvironment,
        tmp_path,
        cluster,
        baseline=baseline,
        phase=phase,
        pod_labels=pod_labels,
        runtime_class_name=runtime_class_name,
        annotations=annotations,
        docker_image=docker_image,
        workdir=workdir,
        mounts=mounts,
        ephemeral_storage_request=ephemeral_storage_request,
        ephemeral_storage_limit=ephemeral_storage_limit,
        allow_public_network=allow_public_network,
        cluster_dns_ip=cluster_dns_ip,
    )


@pytest.fixture(autouse=True)
def no_service_account_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run each test off-cluster, whatever the host runs in, until it writes a token."""
    from harbor_kubernetes import environment as module

    monkeypatch.setattr(
        module, "SERVICE_TOKEN_FILENAME", str(tmp_path / "absent-service-account-token")
    )


def _with_service_account_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    from harbor_kubernetes import environment as module

    token = tmp_path / "service-account-token"
    token.write_text("in-cluster", encoding="utf-8")
    monkeypatch.setattr(module, "SERVICE_TOKEN_FILENAME", str(token))
    return token


def _with_kubeconfig_locations(
    monkeypatch: pytest.MonkeyPatch, *locations: str | Path
) -> None:
    from harbor_kubernetes import environment as module

    monkeypatch.setattr(
        module,
        "KUBE_CONFIG_DEFAULT_LOCATION",
        os.pathsep.join(str(location) for location in locations),
    )


# A ``~`` entry the client cannot expand: no user of this name exists.
_UNEXPANDABLE_HOME_ENTRY = "~nosuchuser12345/config"


def _uncheckable_entry(tmp_path: Path) -> Path:
    """Return a path in *tmp_path* whose name is too long for the file system to stat.

    ``os.stat`` raises OSError (ENAMETOOLONG) for it, where the client's own reader
    sees no file. Should the file system accept such a name, the tests that use it
    would prove nothing, so this fails first.
    """
    uncheckable = tmp_path / ("k" * 300)
    with pytest.raises(OSError) as raised:
        os.stat(uncheckable)
    assert raised.value.errno == errno.ENAMETOOLONG
    return uncheckable


def _with_runner_resolver(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str = "nameserver 172.20.0.10\n",
) -> Path:
    from harbor_kubernetes import environment as module

    resolver = tmp_path / "resolv.conf"
    resolver.write_text(content, encoding="utf-8")
    monkeypatch.setattr(module, "RUNNER_RESOLV_CONF", resolver)
    return resolver


def _write_kubeconfig(path: Path, contexts: list[str], current: str | None) -> Path:
    """Write a kubeconfig with one cluster, user, and context per name in *contexts*."""
    document: dict[str, object] = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [
            {
                "name": name,
                "cluster": {
                    "server": f"https://{name}.example:443",
                    "certificate-authority": str(path.with_name(f"{name}-ca.crt")),
                },
            }
            for name in contexts
        ],
        "contexts": [
            {
                "name": name,
                "context": {"cluster": name, "user": name, "namespace": _NAMESPACE},
            }
            for name in contexts
        ],
        "users": [
            {
                "name": name,
                "user": {
                    "exec": {
                        "apiVersion": "client.authentication.k8s.io/v1beta1",
                        "command": "example-credential-helper",
                        "args": ["token", "--cluster", name],
                    }
                },
            }
            for name in contexts
        ],
    }
    if current is not None:
        document["current-context"] = current
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _record_credential_loads(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[str, str | None]]:
    """Replace both credential loaders with recorders of which one ran, and its context."""
    loads: list[tuple[str, str | None]] = []

    def load_incluster_config(**kwargs: object) -> None:
        del kwargs
        loads.append(("in-cluster", None))

    def load_kube_config(**kwargs: object) -> None:
        context = kwargs.get("context")
        assert context is None or isinstance(context, str)
        loads.append(("kubeconfig", context))

    monkeypatch.setattr(k8s_config, "load_incluster_config", load_incluster_config)
    monkeypatch.setattr(k8s_config, "load_kube_config", load_kube_config)
    return loads


class _ConnectingEnvironment(KubernetesEnvironment):
    """Exposes the credential load a trial's first API call runs."""

    def connect(self) -> KubernetesApis:
        return self._connect()


def _connecting_environment(
    tmp_path: Path, kube_context: str | None
) -> _ConnectingEnvironment:
    environment = fake_environment(_ConnectingEnvironment, tmp_path, FakeCluster())
    assert isinstance(environment, _ConnectingEnvironment)
    environment.kube_context = kube_context
    return environment


async def test_start_boots_one_root_pod_carrying_the_labels_and_runtime_class(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    workdir = tmp_path / "pod-workdir"
    environment = _environment(
        tmp_path,
        cluster,
        pod_labels={"sandbox-pool": "generic"},
        runtime_class_name="gvisor",
        workdir=workdir,
        ephemeral_storage_request="8Gi",
        ephemeral_storage_limit="16Gi",
    )
    staged = environment.environment_dir / ".harbor-kubernetes" / "setup.sh"
    staged.parent.mkdir()
    staged.write_text("echo setup\n", encoding="utf-8")

    await environment.start(False)

    assert cluster.calls == [
        ("create_policy", _POLICY),
        ("create_pod", _POD),
        ("patch_policy", _POLICY),
    ]
    policy = cluster.policies[_POLICY]
    assert policy["metadata"]["labels"] == {
        "sandbox-pool": "generic",
        SESSION_LABEL: _POD,
    }
    assert [sorted(rule) for rule in policy["spec"].get("egress", [])] == [
        ["toEndpoints", "toPorts"],
        ["toEndpoints"],
    ]
    assert policy["metadata"].get("ownerReferences") == [
        {"apiVersion": "v1", "kind": "Pod", "name": _POD, "uid": _POD_UID}
    ]
    pod = cluster.pods[_POD]
    metadata = pod.metadata
    spec = pod.spec
    assert metadata is not None
    assert spec is not None
    assert metadata.namespace == _NAMESPACE
    assert metadata.labels == {"sandbox-pool": "generic", SESSION_LABEL: _POD}
    assert spec.runtime_class_name == "gvisor"
    assert spec.automount_service_account_token is False
    assert spec.enable_service_links is False
    assert spec.restart_policy == "Never"
    assert spec.dns_policy == "None"
    assert spec.dns_config is not None
    assert spec.dns_config.nameservers == ["127.0.0.1"]
    [container] = spec.containers
    assert container.image == _IMAGE
    assert container.args == ["sleep", "infinity"]
    assert container.security_context is not None
    assert container.security_context.run_as_user == 0
    assert container.resources is not None
    assert container.resources.requests == {
        "cpu": "2",
        "memory": "4096Mi",
        "ephemeral-storage": "8Gi",
    }
    assert container.resources.limits == {
        "cpu": "2",
        "memory": "4096Mi",
        "ephemeral-storage": "16Gi",
    }
    assert spec.volumes is None
    assert container.volume_mounts is None
    assert (workdir / ".harbor-kubernetes" / "setup.sh").read_text(
        encoding="utf-8"
    ) == "echo setup\n"


async def test_a_pod_left_by_an_earlier_attempt_at_the_same_trial_is_replaced(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    cluster.pods[_POD] = environment.pod_manifest()

    await environment.start(False)

    assert cluster.calls == [
        ("create_policy", _POLICY),
        ("delete_pod", _POD),
        ("create_pod", _POD),
        ("patch_policy", _POLICY),
    ]
    metadata = cluster.pods[_POD].metadata
    assert metadata is not None
    assert metadata.annotations == {SESSION_ID_ANNOTATION: _SESSION}


async def test_a_policy_left_by_an_earlier_attempt_is_replaced_and_deleted_at_stop(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    leftover = environment.network_policy_manifest(environment.network_policy)
    assert leftover is not None
    cluster.policies[_POLICY] = leftover
    cluster.resource_versions[_POLICY] = 4

    await environment.start(False)
    await environment.stop(delete=True)

    assert cluster.calls[0] == ("replace_policy", _POLICY)
    assert cluster.calls[-1] == ("delete_policy", _POLICY)
    assert cluster.policies == {}


async def test_a_malformed_live_policy_resource_version_is_refused(
    tmp_path: Path,
) -> None:
    class MalformedPolicyCluster(FakeCluster):
        @override
        def get_namespaced_custom_object(
            self,
            group: str,
            version: str,
            namespace: str,
            plural: str,
            name: str,
        ) -> object:
            del group, version, namespace, plural, name
            return {"metadata": {}}

    cluster = MalformedPolicyCluster()
    environment = _environment(tmp_path, cluster)
    leftover = environment.network_policy_manifest(environment.network_policy)
    assert leftover is not None
    cluster.policies[_POLICY] = leftover
    cluster.resource_versions[_POLICY] = 4

    with pytest.raises(RuntimeError, match="metadata.resourceVersion"):
        await environment.start(False)


async def test_a_pod_another_session_folds_onto_is_never_deleted(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    other = environment.pod_manifest()
    other_session = "task-7__aB3De__env"
    assert other.metadata is not None
    other.metadata.annotations = {SESSION_ID_ANNOTATION: other_session}
    cluster.pods[_POD] = other

    with pytest.raises(RuntimeError, match="not this trial's to replace") as raised:
        await environment.start(False)

    assert other_session in str(raised.value)
    assert ("delete_pod", _POD) not in cluster.calls
    assert cluster.pods[_POD] is other


def test_an_image_mount_is_the_pods_read_only_image_volume(tmp_path: Path) -> None:
    mounts: list[ServiceVolumeConfig] = [
        {
            "type": "bind",
            "source": str(tmp_path / "agent"),
            "target": "/logs/agent",
        },
        {
            "type": "image",
            "source": "registry.example/cli:1",
            "target": "/opt/agent-cli",
            "read_only": True,
        },
    ]
    environment = _environment(tmp_path, FakeCluster(), mounts=mounts)

    pod = environment.pod_manifest()
    assert pod.spec is not None
    assert pod.spec.volumes is not None
    [volume] = pod.spec.volumes
    assert volume.image is not None
    assert {
        "reference": volume.image.reference,
        "pullPolicy": volume.image.pull_policy,
    } == {"reference": "registry.example/cli:1", "pullPolicy": "IfNotPresent"}
    [container] = pod.spec.containers
    assert container.volume_mounts is not None
    [mount] = container.volume_mounts
    assert (mount.name, mount.mount_path, mount.read_only) == (
        volume.name,
        "/opt/agent-cli",
        True,
    )


def test_an_environment_subclass_can_rewrite_an_image_mount_reference(
    tmp_path: Path,
) -> None:
    class RewritingEnvironment(KubernetesEnvironment):
        @override
        def resolve_image_mount_reference(self, reference: str) -> str:
            return f"mirror.example/{reference}"

    environment = fake_environment(
        RewritingEnvironment,
        tmp_path,
        FakeCluster(),
        mounts=[
            ServiceVolumeConfig(
                type="image",
                source="registry.example/cli:1",
                target="/opt/cli",
                read_only=True,
            )
        ],
    )

    pod = environment.pod_manifest()
    assert pod.spec is not None
    assert pod.spec.volumes is not None
    [volume] = pod.spec.volumes
    assert volume.image is not None
    assert volume.image.reference == "mirror.example/registry.example/cli:1"
    [container] = pod.spec.containers
    assert container.volume_mounts is not None
    assert container.volume_mounts[0].read_only is True


async def test_a_no_network_baseline_is_in_force_before_the_pod_exists(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster(egress_closes_after=2)
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)

    await environment.start(False)

    assert cluster.calls == [
        ("create_policy", _POLICY),
        ("create_pod", _POD),
        ("patch_policy", _POLICY),
    ]
    policy = cluster.policies[_POLICY]
    assert policy["apiVersion"] == "cilium.io/v2"
    assert policy["kind"] == "CiliumNetworkPolicy"
    assert policy["spec"]["endpointSelector"] == {
        "matchLabels": {
            "io.kubernetes.pod.namespace": _NAMESPACE,
            SESSION_LABEL: _POD,
        }
    }
    assert policy["spec"].get("egressDeny") == [{"toEntities": ["all"]}]
    assert "egress" not in policy["spec"]
    assert cluster.probes == 4


async def test_switching_to_no_network_returns_once_the_cni_has_closed_egress(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster(egress_closes_after=3)
    environment = _environment(tmp_path, cluster)
    await environment.start(False)

    await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    assert cluster.calls[-1] == ("replace_policy", _POLICY)
    assert cluster.policies[_POLICY]["spec"].get("egressDeny") == [
        {"toEntities": ["all"]}
    ]
    assert cluster.probes == 5

    await environment.set_network_policy(_policy(NetworkMode.ALLOWLIST))

    assert cluster.calls[-1] == ("replace_policy", _POLICY)
    assert "delete_policy" not in [operation for operation, _ in cluster.calls]
    baseline = cluster.policies[_POLICY]["spec"]
    assert "egressDeny" not in baseline
    assert [sorted(rule) for rule in baseline.get("egress", [])] == [
        ["toEndpoints", "toPorts"],
        ["toEndpoints"],
    ]


def test_a_trial_that_asks_for_the_world_is_handled_by_the_public_network_setting(
    tmp_path: Path,
) -> None:
    for baseline, phase in (
        (NetworkMode.PUBLIC, NetworkMode.NO_NETWORK),
        (NetworkMode.ALLOWLIST, NetworkMode.PUBLIC),
    ):
        environment = _environment(
            tmp_path / f"allowed-{baseline.value}-{phase.value}",
            FakeCluster(),
            baseline=baseline,
            phase=phase,
        )
        assert environment.allow_public_network is True

    for baseline, phase in (
        (NetworkMode.PUBLIC, NetworkMode.NO_NETWORK),
        (NetworkMode.ALLOWLIST, NetworkMode.PUBLIC),
    ):
        cluster = FakeCluster()
        with pytest.raises(ValueError):
            _environment(
                tmp_path / f"refused-{baseline.value}-{phase.value}",
                cluster,
                baseline=baseline,
                phase=phase,
                allow_public_network=False,
            )
        assert cluster.calls == []


async def test_switching_to_public_deletes_the_restricted_policy_and_leaves_the_pod_running(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(
        tmp_path,
        cluster,
        baseline=NetworkMode.NO_NETWORK,
        phase=NetworkMode.PUBLIC,
    )
    await environment.start(False)
    assert environment.network_policy_manifest(_policy(NetworkMode.PUBLIC)) is None

    await environment.set_network_policy(_policy(NetworkMode.PUBLIC))

    assert cluster.calls[-1] == ("delete_policy", _POLICY)
    assert _POLICY not in cluster.policies
    assert _POD in cluster.pods
    assert environment.network_policy.network_mode == NetworkMode.PUBLIC


async def test_a_policy_another_writer_updated_is_still_replaced_in_place(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    cluster.resource_versions[_POLICY] += 7

    await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    assert cluster.calls[-1] == ("replace_policy", _POLICY)
    assert "delete_policy" not in [operation for operation, _ in cluster.calls]
    assert cluster.policies[_POLICY]["spec"].get("egressDeny") == [
        {"toEntities": ["all"]}
    ]


@pytest.mark.parametrize(
    "baseline",
    [NetworkMode.ALLOWLIST, NetworkMode.NO_NETWORK],
    ids=["allowlist-baseline", "no-network-baseline"],
)
async def test_ciliums_status_write_after_the_policy_is_created_never_fails_the_start(
    tmp_path: Path, baseline: NetworkMode
) -> None:
    """A Cilium status write after policy creation must not fail trial startup."""
    cluster = FakeCluster(cilium_reports_status=True, egress_closes_after=1)
    environment = _environment(tmp_path, cluster, baseline=baseline)
    created = environment.network_policy_manifest(environment.network_policy)
    assert created is not None

    await environment.start(False)

    assert cluster.status_writes == 1
    policy = cluster.policies[_POLICY]
    assert policy["metadata"].get("ownerReferences") == [
        {"apiVersion": "v1", "kind": "Pod", "name": _POD, "uid": _POD_UID}
    ]
    assert policy["spec"] == created["spec"]
    assert policy["metadata"]["labels"] == created["metadata"]["labels"]
    assert cluster.calls == [
        ("create_policy", _POLICY),
        ("create_pod", _POD),
        ("patch_policy", _POLICY),
    ]


async def test_a_policy_gone_before_its_owner_is_named_is_written_whole_again(
    tmp_path: Path,
) -> None:
    """A policy deleted after the first apply is written again with its pod owner."""

    class PolicyLostOnPodCreate(FakeCluster):
        @override
        def create_namespaced_pod(
            self, namespace: str, body: k8s_client.V1Pod
        ) -> k8s_client.V1Pod:
            created = super().create_namespaced_pod(namespace=namespace, body=body)
            del self.policies[_POLICY]
            return created

    cluster = PolicyLostOnPodCreate()
    environment = _environment(tmp_path, cluster)

    await environment.start(False)

    assert cluster.calls == [
        ("create_policy", _POLICY),
        ("create_pod", _POD),
        ("create_policy", _POLICY),
    ]
    policy = cluster.policies[_POLICY]
    assert policy["metadata"].get("ownerReferences") == [
        {"apiVersion": "v1", "kind": "Pod", "name": _POD, "uid": _POD_UID}
    ]
    created = environment.network_policy_manifest(environment.network_policy)
    assert created is not None
    assert policy["spec"] == created["spec"]


async def test_a_phase_switch_racing_ciliums_status_write_replaces_at_the_fresh_version(
    tmp_path: Path,
) -> None:
    """A phase switch retries a 409 at a freshly read policy resource version."""
    cluster = FakeCluster(cilium_reports_status=True)
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    cluster.status_writes_pending[_POLICY] = 2

    await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    assert cluster.calls[3:] == [
        ("replace_policy_conflict", _POLICY),
        ("replace_policy_conflict", _POLICY),
        ("replace_policy", _POLICY),
    ]
    policy = cluster.policies[_POLICY]
    desired = environment.network_policy_manifest(_policy(NetworkMode.NO_NETWORK))
    assert desired is not None
    assert policy["spec"] == desired["spec"]
    assert policy["metadata"].get("ownerReferences") == [
        {"apiVersion": "v1", "kind": "Pod", "name": _POD, "uid": _POD_UID}
    ]


async def test_a_replace_refused_on_every_attempt_fails_the_phase_switch(
    tmp_path: Path,
) -> None:
    """A phase switch stops after its bounded number of conflicting replaces."""
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    before = cluster.policies[_POLICY]
    attempts = environment.POLICY_REPLACE_ATTEMPTS
    cluster.status_writes_pending[_POLICY] = attempts

    with pytest.raises(k8s_client.ApiException) as refused:
        await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    assert refused.value.status == 409
    assert cluster.calls[3:] == [("replace_policy_conflict", _POLICY)] * attempts
    assert cluster.policies[_POLICY] == before


def test_an_allowlist_reaches_ipv6_addresses_and_ranges_as_cidrs(
    tmp_path: Path,
) -> None:
    environment = _environment(tmp_path, FakeCluster())

    manifest = environment.network_policy_manifest(
        NetworkPolicy(
            network_mode=NetworkMode.ALLOWLIST,
            allowed_hosts=["2001:db8::7", "2001:db8:42::/48", "203.0.113.7"],
        )
    )

    assert manifest is not None
    assert {
        "toCIDR": ["2001:db8::7/128", "2001:db8:42::/48", "203.0.113.7/32"]
    } in manifest["spec"].get("egress", [])


@pytest.mark.parametrize("entry", ["api.example.com", "198.51.100.1/24"])
async def test_an_allowlist_entry_a_cidr_policy_cannot_hold_is_refused(
    tmp_path: Path, entry: str
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)
    await environment.start(False)
    before = cluster.policies[_POLICY]
    calls = list(cluster.calls)
    allowlist = NetworkPolicy(
        network_mode=NetworkMode.ALLOWLIST, allowed_hosts=["203.0.113.7", entry]
    )

    with pytest.raises(ValueError):
        environment.network_policy_manifest(allowlist)
    with pytest.raises(ValueError):
        await environment.set_network_policy(allowlist)

    assert cluster.policies[_POLICY] == before
    assert cluster.calls == calls


async def test_a_no_network_policy_the_cni_never_enforces_fails_closed(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster(egress_closes_after=1_000_000)
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0

    with pytest.raises(RuntimeError, match="still not closed"):
        await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))


async def test_egress_convergence_uses_remote_command_and_reports_its_launch_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class ShellProbeCluster(FakeCluster):
        @override
        def open_exec(
            self, pod: str, namespace: str, command: list[str], stdin: bool
        ) -> FakeExecStream:
            if len(command) == 3 and "/dev/tcp/" in command[-1]:
                # Run the real probe script, but never open a socket in this test.
                assert "missing-egress-hook" in command[-1]
                return FakeExecStream(command, None, attempt_timeout_sec=5)
            return super().open_exec(pod, namespace, command, stdin)

    environment = _environment(tmp_path, ShellProbeCluster(), workdir=tmp_path)
    await environment.start(False)
    build_command = environment.remote_command

    def failing_hook(
        command: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: str | int | None = None,
        timeout_sec: int | None = None,
    ) -> str:
        assert user == "root"
        return build_command(
            'printf "probe hook: %s|%s\\n" "$PWD" "$PROBE_TOKEN" >&2; '
            + "exec ./missing-egress-hook; "
            + command,
            cwd=cwd,
            env=env,
            user=user,
            timeout_sec=timeout_sec,
        )

    monkeypatch.setattr(environment, "remote_command", failing_hook)
    environment.POLICY_CONVERGE_TIMEOUT_SEC = 0.0
    environment.default_user = "task-user"
    monkeypatch.setattr(
        environment, "_persistent_env", {"PROBE_TOKEN": "task environment"}
    )
    with pytest.raises(
        RuntimeError, match=r"Egress probe .* failed \(exit 127\)"
    ) as error:
        await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    diagnostic = str(error.value)
    assert f"probe hook: {tmp_path}|task environment" in diagnostic
    assert "missing-egress-hook" in diagnostic
    assert "GNU coreutils" not in diagnostic


@pytest.mark.parametrize("user", [0, "root"])
def test_remote_command_untimed_root_preserves_shell_signal_result(
    tmp_path: Path, user: str | int
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    workdir = tmp_path / "task's workdir"
    workdir.mkdir()
    token = "task's environment"
    script = environment.remote_command(
        'printf "%s|%s\\n" "$PWD" "$PROBE_TOKEN"; '
        + "printf 'task stderr\\n' >&2; "
        + 'kill -KILL "$$"',
        cwd=str(workdir),
        env={"PROBE_TOKEN": token},
        user=user,
    )

    result = subprocess.run(
        ["dash", "-c", script], capture_output=True, check=False, text=True, timeout=5
    )

    assert (result.stdout, result.stderr, result.returncode) == (
        f"{workdir}|{token}\n",
        "task stderr\nKilled\n",
        137,
    )


async def test_the_convergence_target_is_the_runners_non_loopback_nameserver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    _with_service_account_token(tmp_path, monkeypatch)
    resolver = _with_runner_resolver(
        tmp_path, monkeypatch, "nameserver 127.0.0.1\nnameserver 172.20.0.10\n"
    )
    assert await environment.cluster_dns_probe_target() == "172.20.0.10"

    resolver.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="no non-loopback nameserver"):
        await environment.cluster_dns_probe_target()


async def test_exec_keeps_stdout_stderr_and_status_apart_with_cwd_and_env(
    tmp_path: Path,
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)

    failed = await environment.exec("printf out; printf err >&2; exit 3")
    located = await environment.exec(
        'printf "%s|%s" "$GREETING" "$PWD"',
        cwd=str(tmp_path),
        env={"GREETING": "hello there"},
    )

    assert (failed.stdout, failed.stderr, failed.return_code) == ("out", "err", 3)
    assert located.stdout == f"hello there|{tmp_path}"
    assert located.return_code == 0


async def test_a_timed_out_exec_is_killed_in_the_pod_and_reports_124(
    tmp_path: Path,
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)

    started = time.monotonic()
    result = await environment.exec("sleep 30", timeout_sec=1)

    assert result.return_code == 124
    assert time.monotonic() - started < 15


def _shadow_su(directory: Path, record: Path) -> None:
    directory.mkdir()
    su = directory / "su"
    su.write_text(
        "#!/bin/sh\n"
        + 'if [ "$*" = "--session-command=: --help" ]; then\n'
        + "    printf '%s\\n' --session-command\n"
        + "    exit 0\n"
        + "fi\n"
        + f'printf "[%s]\\n" "$1" >> {record}\n'
        + 'shift; shell=$2; shift 2; exec "$shell" -c "$2"\n',
        encoding="utf-8",
    )
    su.chmod(0o755)


async def test_a_uid_with_no_account_never_runs_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = tmp_path / "su-names"
    record.touch()
    _shadow_su(tmp_path / "bin", record)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    marker = tmp_path / "ran"
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)

    unassigned = await environment.exec(
        f"touch {marker}", user=2**31 - 7, timeout_sec=120
    )
    assigned = await environment.exec("printf ran", user=os.getuid(), timeout_sec=120)
    with pytest.raises(ValueError):
        await environment.exec(f"touch {marker}", user="", timeout_sec=120)

    assert unassigned.return_code != 0
    assert str(2**31 - 7) in (unassigned.stderr or "")
    assert not marker.exists()
    assert (assigned.stdout, assigned.return_code) == ("ran", 0)
    assert (
        record.read_text(encoding="utf-8") == f"[{pwd.getpwuid(os.getuid()).pw_name}]\n"
    )


@pytest.mark.parametrize("timeout_sec", [120, None], ids=["attached", "detached"])
@pytest.mark.parametrize("user", ["-", "--login"])
async def test_an_option_like_user_name_is_rejected_before_exec(
    tmp_path: Path, timeout_sec: int | None, user: str
) -> None:
    environment = _environment(tmp_path, FakeCluster())

    with pytest.raises(ValueError, match="starts with '-'"):
        await environment.exec("exit 0", user=user, timeout_sec=timeout_sec)


async def test_a_file_round_trips_byte_exact_with_its_mode(tmp_path: Path) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    payload = bytes(range(256)) * 64
    source = tmp_path / "source.bin"
    source.write_bytes(payload)
    source.chmod(0o750)
    in_pod = tmp_path / "pod" / "deep" / "path" / "file.bin"

    await environment.upload_file(source, str(in_pod))
    await environment.download_file(str(in_pod), tmp_path / "back" / "file.bin")

    assert (tmp_path / "back" / "file.bin").read_bytes() == payload
    assert in_pod.stat().st_mode & 0o777 == 0o750


@pytest.mark.parametrize("directory", [False, True])
@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 262400])
async def test_uploads_use_bounded_stdin_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: bool, size: int
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    frames: list[int] = []
    original = FakeExecStream.write_stdin

    def bounded_write(stream: FakeExecStream, data: str | bytes) -> None:
        assert len(data) <= 64 * 1024
        frames.append(len(data))
        original(stream, data)

    monkeypatch.setattr(FakeExecStream, "write_stdin", bounded_write)
    source = tmp_path / "source"
    source.mkdir()
    # Distinct full frames catch reordering or replay as well as dropped bytes.
    payload = bytes((index + index // (64 * 1024)) % 256 for index in range(size))
    (source / "data.bin").write_bytes(payload)
    target = tmp_path / "pod" / "received"
    if directory:
        await environment.upload_dir(source, str(target))
        target /= "data.bin"
    else:
        await environment.upload_file(source / "data.bin", str(target))

    if size > 64 * 1024:
        assert len(frames) > 1
    assert target.read_bytes() == payload


@pytest.mark.parametrize("directory", [False, True])
async def test_uploads_reject_short_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: bool
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    original = FakeExecStream.write_stdin

    def short_write(stream: FakeExecStream, data: str | bytes) -> None:
        original(stream, data[:-1])

    monkeypatch.setattr(FakeExecStream, "write_stdin", short_write)
    source = tmp_path / "source"
    source.mkdir()
    (source / "data.bin").write_bytes(b"abc")
    target = tmp_path / "pod" / "received"

    # A tar missing only its last padding byte still extracts successfully.
    # Both receivers must reject EOF before their advertised byte count.
    with pytest.raises(RuntimeError, match="expected .* bytes, received"):
        if directory:
            await environment.upload_dir(source, str(target))
        else:
            await environment.upload_file(source / "data.bin", str(target))


async def test_downloading_a_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    target = tmp_path / "x"

    with pytest.raises(FileNotFoundError):
        await environment.download_file(str(tmp_path / "absent"), target)
    with pytest.raises(IsADirectoryError):
        await environment.download_file(str(tmp_path), tmp_path / "y")
    assert not target.exists()


async def test_a_directory_round_trips_and_a_missing_one_raises(tmp_path: Path) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    source = tmp_path / "logs"
    (source / "nested").mkdir(parents=True)
    (source / "top.txt").write_text("top", encoding="utf-8")
    (source / "nested" / "data.bin").write_bytes(b"\x00\xff\x10")
    in_pod = tmp_path / "pod" / "logs"

    await environment.upload_dir(source, str(in_pod))
    await environment.download_dir(str(in_pod), tmp_path / "back")

    assert (tmp_path / "back" / "top.txt").read_text(encoding="utf-8") == "top"
    assert (tmp_path / "back" / "nested" / "data.bin").read_bytes() == b"\x00\xff\x10"
    with pytest.raises(FileNotFoundError):
        await environment.download_dir(str(tmp_path / "absent"), tmp_path / "z")


async def test_an_upload_creates_its_directories_0755_whatever_the_execs_umask(
    tmp_path: Path,
) -> None:
    environment = _environment(tmp_path, FakeCluster())
    await environment.start(False)
    source = tmp_path / "tests"
    (source / "verdict").mkdir(parents=True)
    (source / "verdict").chmod(0o755)
    script = source / "test.sh"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    script.chmod(0o755)
    single = tmp_path / "single.json"
    single.write_text("{}", encoding="utf-8")
    single.chmod(0o644)
    pod = tmp_path / "pod"

    previous = os.umask(0)
    try:
        await environment.upload_dir(source, str(pod / "tests"))
        await environment.upload_file(single, str(pod / "deep" / "single.json"))
    finally:
        _ = os.umask(previous)

    modes = {
        path.relative_to(pod).as_posix(): stat.S_IMODE(path.stat().st_mode)
        for path in (pod, *sorted(pod.rglob("*")))
    }
    assert modes == {
        ".": 0o755,
        "deep": 0o755,
        "deep/single.json": 0o644,
        "tests": 0o755,
        "tests/test.sh": 0o755,
        "tests/verdict": 0o755,
    }


async def test_stop_deletes_the_pod_before_lifting_its_network_policy(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)
    await environment.start(False)

    await environment.stop(delete=True)

    assert cluster.calls[-2:] == [("delete_pod", _POD), ("delete_policy", _POLICY)]
    assert cluster.pods == {}
    assert cluster.policies == {}
    [deletion] = cluster.pod_deletions
    assert deletion is not None
    assert deletion.propagation_policy == "Orphan"


async def test_stop_without_delete_leaves_the_pod_running(tmp_path: Path) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)

    await environment.stop(delete=False)

    assert _POD in cluster.pods


async def test_an_image_pull_failure_fails_start_without_waiting_out_the_timeout(
    tmp_path: Path,
) -> None:
    environment = _environment(tmp_path, FakeCluster(waiting_reason="ImagePullBackOff"))

    with pytest.raises(RuntimeError, match="ImagePullBackOff"):
        await environment.start(False)


async def test_exec_into_a_deleted_pod_raises_pod_gone(tmp_path: Path) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    cluster.pods.clear()

    with pytest.raises(KubernetesPodGoneError):
        await environment.exec("true")


def test_a_compose_task_is_refused(tmp_path: Path) -> None:
    compose = tmp_path / "task" / "environment" / "docker-compose.yaml"
    compose.parent.mkdir(parents=True)
    compose.write_text("services: {}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="compose"):
        _environment(tmp_path, FakeCluster())


def test_a_task_without_a_prebuilt_image_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="docker_image"):
        _environment(tmp_path, FakeCluster(), docker_image=None)


def test_pod_labels_may_not_take_the_providers_session_label(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=SESSION_LABEL):
        _environment(tmp_path, FakeCluster(), pod_labels={SESSION_LABEL: "x"})


def test_preflight_accepts_a_kubeconfig_and_refuses_no_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from harbor_kubernetes import environment as module

    kubeconfig = tmp_path / "kubeconfig"
    monkeypatch.setattr(module, "KUBE_CONFIG_DEFAULT_LOCATION", str(kubeconfig))
    with pytest.raises(SystemExit, match="found neither"):
        KubernetesEnvironment.preflight()

    kubeconfig.write_text("apiVersion: v1\n", encoding="utf-8")
    KubernetesEnvironment.preflight()


@pytest.mark.parametrize(
    "location",
    ["", os.pathsep],
    ids=["empty", "separators-only"],
)
def test_preflight_with_no_kubeconfig_location_says_none_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, location: str
) -> None:
    _with_kubeconfig_locations(monkeypatch, location)
    with pytest.raises(SystemExit) as refused:
        KubernetesEnvironment.preflight()

    message = str(refused.value)
    assert "found neither" in message
    assert "no kubeconfig location" in message
    assert "looked for" not in message

    # With an in-cluster token, preflight accepts the run whatever KUBECONFIG names.
    _with_service_account_token(tmp_path, monkeypatch)
    KubernetesEnvironment.preflight()


def test_preflight_accepts_a_kubeconfig_after_missing_and_empty_entries_or_under_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    _with_kubeconfig_locations(monkeypatch, tmp_path / "missing", "", kubeconfig)
    KubernetesEnvironment.preflight()

    monkeypatch.setenv("HOME", str(tmp_path))
    _with_kubeconfig_locations(monkeypatch, f"~/{kubeconfig.name}")
    KubernetesEnvironment.preflight()


def test_preflight_skips_a_home_entry_it_cannot_expand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Should such a user ever exist, the entry would expand and this test prove nothing.
    assert os.path.expanduser(_UNEXPANDABLE_HOME_ENTRY) == _UNEXPANDABLE_HOME_ENTRY
    _with_kubeconfig_locations(monkeypatch, _UNEXPANDABLE_HOME_ENTRY)
    with pytest.raises(SystemExit) as refused:
        KubernetesEnvironment.preflight()

    message = str(refused.value)
    assert "found neither" in message
    assert _UNEXPANDABLE_HOME_ENTRY in message

    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    _with_kubeconfig_locations(monkeypatch, _UNEXPANDABLE_HOME_ENTRY, "", kubeconfig)
    KubernetesEnvironment.preflight()


def test_preflight_skips_an_entry_it_cannot_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uncheckable = _uncheckable_entry(tmp_path)
    _with_kubeconfig_locations(monkeypatch, uncheckable)
    with pytest.raises(SystemExit) as refused:
        KubernetesEnvironment.preflight()

    message = str(refused.value)
    assert "found neither" in message
    assert str(uncheckable) in message

    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    _with_kubeconfig_locations(monkeypatch, uncheckable, "", kubeconfig)
    KubernetesEnvironment.preflight()


def test_preflight_refuses_a_kubeconfig_file_named_with_a_trailing_slash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    # The client skips an entry os.path.exists rejects; should this one pass, the test
    # would prove nothing.
    assert not os.path.exists(f"{kubeconfig}/")
    _with_kubeconfig_locations(monkeypatch, f"{kubeconfig}/")
    with pytest.raises(SystemExit) as refused:
        KubernetesEnvironment.preflight()

    message = str(refused.value)
    assert "found neither" in message
    assert f"{kubeconfig}/" in message


def test_preflight_reads_a_dot_before_tilde_relative_to_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    work = tmp_path / "work"
    home.mkdir()
    work.mkdir()
    _write_kubeconfig(home / "config", ["remote-cluster"], current="remote-cluster")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)
    _with_kubeconfig_locations(monkeypatch, "./~/config")
    with pytest.raises(SystemExit) as refused:
        KubernetesEnvironment.preflight()

    message = str(refused.value)
    assert "found neither" in message
    assert "./~/config" in message

    (work / "~").mkdir()
    _write_kubeconfig(
        work / "~" / "config", ["remote-cluster"], current="remote-cluster"
    )
    KubernetesEnvironment.preflight()


class _PodDeletionFails(FakeCluster):
    @override
    def delete_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        body: k8s_client.V1DeleteOptions | None = None,
    ) -> object:
        del name, namespace, body
        raise k8s_client.ApiException(status=500, reason="InternalError")


async def test_a_failed_pod_delete_keeps_its_policy_and_surfaces_the_error(
    tmp_path: Path,
) -> None:
    cluster = _PodDeletionFails()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)

    with pytest.raises(k8s_client.ApiException) as raised:
        await environment.stop(delete=True)

    assert raised.value.status == 500
    assert _POD in cluster.pods
    assert _POLICY in cluster.policies


async def test_downloading_from_a_deleted_pod_raises_pod_gone(tmp_path: Path) -> None:
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)
    await environment.start(False)
    cluster.pods.clear()

    with pytest.raises(KubernetesPodGoneError):
        await environment.download_file("/etc/hostname", tmp_path / "hostname")


@pytest.mark.parametrize(
    ("annotations", "expected"),
    [({"example.com/owner": "team"}, {"example.com/owner": "team"}), (None, None)],
)
def test_the_trial_pod_carries_caller_annotations_beside_its_session(
    tmp_path: Path,
    annotations: dict[str, str] | None,
    expected: dict[str, str] | None,
) -> None:
    pod = _environment(tmp_path, FakeCluster(), annotations=annotations).pod_manifest()
    assert pod.metadata is not None
    assert pod.metadata.annotations == {
        **(expected or {}),
        SESSION_ID_ANNOTATION: _SESSION,
    }
    assert pod.metadata.labels == {SESSION_LABEL: _POD}


async def test_public_baseline_then_no_network_phase_creates_a_policy_and_waits_closed(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    environment = _environment(
        tmp_path,
        cluster,
        baseline=NetworkMode.PUBLIC,
        phase=NetworkMode.NO_NETWORK,
    )
    await environment.start(False)
    assert cluster.calls == [("create_pod", _POD)]

    await environment.set_network_policy(_policy(NetworkMode.NO_NETWORK))

    assert cluster.calls[-1] == ("create_policy", _POLICY)
    assert cluster.policies[_POLICY]["spec"].get("egressDeny") == [
        {"toEntities": ["all"]}
    ]
    assert cluster.probes == 2


async def test_public_transitions_are_refused_when_public_network_is_disabled(
    tmp_path: Path,
) -> None:
    for baseline, phase in (
        (NetworkMode.PUBLIC, NetworkMode.NO_NETWORK),
        (NetworkMode.NO_NETWORK, NetworkMode.PUBLIC),
    ):
        cluster = FakeCluster()
        with pytest.raises(ValueError, match="network_mode='public'"):
            _environment(
                tmp_path / f"{baseline.value}-{phase.value}",
                cluster,
                baseline=baseline,
                phase=phase,
                allow_public_network=False,
            )
        assert cluster.calls == []
        assert cluster.pods == {}
        assert cluster.policies == {}


async def test_missing_dns_target_refuses_before_creating_the_pod(
    tmp_path: Path,
) -> None:
    cluster = FakeCluster()
    cluster.service_dns_ip = None
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)
    with pytest.raises(RuntimeError, match="cluster_dns_ip"):
        await environment.start(False)

    assert ("create_pod", _POD) not in cluster.calls
    assert cluster.pods == {}


async def test_public_network_is_allowed_without_creating_a_cilium_policy(
    tmp_path: Path,
) -> None:
    """A plain Harbor public task does not require Cilium."""
    cluster = FakeCluster()
    environment = _environment(
        tmp_path,
        cluster,
        baseline=NetworkMode.PUBLIC,
        phase=NetworkMode.PUBLIC,
    )

    await environment.start(False)

    assert cluster.calls == [("create_pod", environment.pod_name)]
    assert cluster.policies == {}


async def test_a_public_trial_starts_where_cilium_requests_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A public trial sends no Cilium request, so a role without Cilium rights runs it."""
    cluster = FakeCluster()
    cilium_requests: list[str] = []

    def refuse(**kwargs: object) -> object:
        cilium_requests.append(str(kwargs.get("name", kwargs.get("plural"))))
        raise k8s_client.ApiException(status=403, reason="Forbidden")

    for method in (
        "create_namespaced_custom_object",
        "get_namespaced_custom_object",
        "patch_namespaced_custom_object",
        "replace_namespaced_custom_object",
        "delete_namespaced_custom_object",
    ):
        monkeypatch.setattr(cluster, method, refuse)
    environment = _environment(
        tmp_path,
        cluster,
        baseline=NetworkMode.PUBLIC,
        phase=NetworkMode.PUBLIC,
    )

    await environment.start(False)
    await environment.stop(delete=True)

    assert cilium_requests == []
    assert ("create_pod", environment.pod_name) in cluster.calls


async def test_off_cluster_dns_target_uses_kube_dns_service_or_an_explicit_override(
    tmp_path: Path,
) -> None:
    """No-network convergence finds a cluster address without reading a laptop resolver."""
    cluster = FakeCluster()
    environment = _environment(tmp_path, cluster)

    assert await environment.cluster_dns_probe_target() == "10.96.0.10"

    override = _environment(tmp_path / "override", cluster, cluster_dns_ip="10.0.0.53")
    assert await override.cluster_dns_probe_target() == "10.0.0.53"

    cluster.service_dns_ip = None
    unavailable = _environment(tmp_path / "missing", cluster)
    with pytest.raises(RuntimeError, match="cluster_dns_ip"):
        await unavailable.cluster_dns_probe_target()


async def test_off_cluster_dns_service_lookup_runs_off_the_event_loop(
    tmp_path: Path,
) -> None:
    class ThreadRecordingCluster(FakeCluster):
        def __init__(self) -> None:
            super().__init__()
            self.service_read_thread_ids: list[int] = []

        @override
        def read_namespaced_service(
            self, name: str, namespace: str
        ) -> k8s_client.V1Service:
            self.service_read_thread_ids.append(threading.get_ident())
            return super().read_namespaced_service(name, namespace)

    cluster = ThreadRecordingCluster()
    environment = _environment(tmp_path, cluster)

    assert await environment.cluster_dns_probe_target() == "10.96.0.10"
    assert cluster.service_read_thread_ids != [threading.get_ident()]


def test_an_explicit_kube_context_wins_over_the_in_cluster_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pod told to reach another cluster loads that context, not its own token."""
    token = _with_service_account_token(tmp_path, monkeypatch)
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["other-cluster", "remote-cluster"], current=None
    )
    _with_kubeconfig_locations(monkeypatch, kubeconfig)
    loads = _record_credential_loads(monkeypatch)
    environment = _connecting_environment(tmp_path, "remote-cluster")

    environment.connect()
    assert loads == [("kubeconfig", "remote-cluster")]

    token.unlink()
    environment.connect()
    assert loads == [("kubeconfig", "remote-cluster"), ("kubeconfig", "remote-cluster")]


@pytest.mark.parametrize(
    ("in_pod", "kube_context", "empty_file"),
    [
        (True, "absent-cluster", False),
        (True, "", False),
        (False, "absent-cluster", False),
        (True, "remote-cluster", True),
    ],
    ids=[
        "in-pod-missing-name",
        "in-pod-empty-name",
        "off-cluster-missing-name",
        "in-pod-empty-file",
    ],
)
def test_a_kube_context_the_kubeconfig_lacks_is_refused_before_any_credential_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    in_pod: bool,
    kube_context: str,
    empty_file: bool,
) -> None:
    """The refusal names the context and every kubeconfig file it read."""
    if in_pod:
        _with_service_account_token(tmp_path, monkeypatch)
    if empty_file:
        empty = tmp_path / "empty-kubeconfig"
        empty.touch()
        remote = _write_kubeconfig(
            tmp_path / "remote-kubeconfig", ["remote-cluster"], current=None
        )
        read = [remote, empty]
        locations = read
    else:
        other = _write_kubeconfig(
            tmp_path / "other-kubeconfig", ["other-cluster"], current="other-cluster"
        )
        remote = _write_kubeconfig(
            tmp_path / "remote-kubeconfig", ["remote-cluster"], current=None
        )
        read = [other, remote]
        locations = [other, tmp_path / "not-there", remote]
    _with_kubeconfig_locations(monkeypatch, *locations)
    loads = _record_credential_loads(monkeypatch)
    environment = _connecting_environment(tmp_path, kube_context)

    with pytest.raises(k8s_config.ConfigException) as refused:
        environment.connect()

    message = str(refused.value)
    assert repr(kube_context) in message
    for kubeconfig in read:
        assert str(kubeconfig) in message
    assert loads == []


def test_a_kube_context_with_no_kubeconfig_file_is_refused_naming_where_it_looked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_service_account_token(tmp_path, monkeypatch)
    missing = tmp_path / "no-kubeconfig"
    _with_kubeconfig_locations(monkeypatch, missing)
    loads = _record_credential_loads(monkeypatch)
    environment = _connecting_environment(tmp_path, "remote-cluster")

    with pytest.raises(k8s_config.ConfigException) as refused:
        environment.connect()

    message = str(refused.value)
    assert repr("remote-cluster") in message
    assert str(missing) in message
    assert loads == []


@pytest.mark.parametrize(
    "location",
    ["", os.pathsep],
    ids=["empty", "separators-only"],
)
def test_a_kube_context_with_no_kubeconfig_location_is_refused_saying_none_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, location: str
) -> None:
    _with_service_account_token(tmp_path, monkeypatch)
    _with_kubeconfig_locations(monkeypatch, location)
    loads = _record_credential_loads(monkeypatch)

    with pytest.raises(k8s_config.ConfigException) as refused:
        _connecting_environment(tmp_path, "remote-cluster").connect()

    message = str(refused.value)
    assert repr("remote-cluster") in message
    assert "no kubeconfig location" in message
    assert "looked for" not in message
    assert loads == []


@pytest.mark.parametrize(
    "content",
    [
        "apiVersion: v1\nclusters: [unclosed\n",
        "- remote-cluster\n",
        "a-bearer-token\n",
        "apiVersion: v1\nkind: Config\ncontexts: [remote-cluster]\n",
        None,
    ],
    ids=[
        "malformed-yaml",
        "yaml-list",
        "yaml-scalar",
        "context-not-a-mapping",
        "directory",
    ],
)
def test_a_kube_context_whose_kubeconfig_is_not_a_kubeconfig_is_refused_naming_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str | None
) -> None:
    """A file the client cannot read as a kubeconfig holds no context either."""
    _with_service_account_token(tmp_path, monkeypatch)
    broken = tmp_path / "broken-kubeconfig"
    if content is None:
        broken.mkdir()
    else:
        broken.write_text(content, encoding="utf-8")
    _with_kubeconfig_locations(monkeypatch, broken)
    loads = _record_credential_loads(monkeypatch)
    environment = _connecting_environment(tmp_path, "remote-cluster")

    with pytest.raises(k8s_config.ConfigException) as refused:
        environment.connect()

    message = str(refused.value)
    assert repr("remote-cluster") in message
    assert str(broken) in message
    assert loads == []


def test_an_explicit_kube_context_skips_a_home_entry_it_cannot_expand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Should such a user ever exist, the entry would expand and this test prove nothing.
    assert os.path.expanduser(_UNEXPANDABLE_HOME_ENTRY) == _UNEXPANDABLE_HOME_ENTRY
    _with_service_account_token(tmp_path, monkeypatch)
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current=None
    )
    _with_kubeconfig_locations(monkeypatch, _UNEXPANDABLE_HOME_ENTRY, "", kubeconfig)
    loads = _record_credential_loads(monkeypatch)

    _connecting_environment(tmp_path, "remote-cluster").connect()

    assert loads == [("kubeconfig", "remote-cluster")]


def test_an_explicit_kube_context_skips_an_entry_it_cannot_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uncheckable = _uncheckable_entry(tmp_path)
    _with_service_account_token(tmp_path, monkeypatch)
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current=None
    )
    _with_kubeconfig_locations(monkeypatch, uncheckable, "", kubeconfig)
    loads = _record_credential_loads(monkeypatch)

    _connecting_environment(tmp_path, "remote-cluster").connect()

    assert loads == [("kubeconfig", "remote-cluster")]


def test_an_explicit_kube_context_refuses_a_kubeconfig_file_named_with_a_trailing_slash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_service_account_token(tmp_path, monkeypatch)
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current=None
    )
    _with_kubeconfig_locations(monkeypatch, f"{kubeconfig}/")
    loads = _record_credential_loads(monkeypatch)

    with pytest.raises(k8s_config.ConfigException) as refused:
        _connecting_environment(tmp_path, "remote-cluster").connect()

    message = str(refused.value)
    assert repr("remote-cluster") in message
    assert f"{kubeconfig}/" in message
    assert loads == []


def test_without_kube_context_a_pod_uses_its_in_cluster_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_service_account_token(tmp_path, monkeypatch)
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    _with_kubeconfig_locations(monkeypatch, kubeconfig)
    loads = _record_credential_loads(monkeypatch)

    _connecting_environment(tmp_path, None).connect()

    assert loads == [("in-cluster", None)]


def test_without_kube_context_off_cluster_loads_the_kubeconfigs_current_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kubeconfig = _write_kubeconfig(
        tmp_path / "kubeconfig", ["remote-cluster"], current="remote-cluster"
    )
    _with_kubeconfig_locations(monkeypatch, kubeconfig)
    loads = _record_credential_loads(monkeypatch)

    _connecting_environment(tmp_path, None).connect()

    assert loads == [("kubeconfig", None)]


async def test_with_kube_context_the_dns_target_is_read_through_the_context_not_the_runners_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runner's resolver names its own cluster's DNS, not the context's."""
    _with_service_account_token(tmp_path, monkeypatch)
    _with_runner_resolver(tmp_path, monkeypatch)
    environment = _environment(tmp_path, FakeCluster())
    environment.kube_context = "remote-cluster"

    assert await environment.cluster_dns_probe_target() == "10.96.0.10"

    override = _environment(
        tmp_path / "override", FakeCluster(), cluster_dns_ip="10.0.0.53"
    )
    override.kube_context = "remote-cluster"
    assert await override.cluster_dns_probe_target() == "10.0.0.53"


async def test_with_kube_context_a_missing_kube_dns_service_is_refused_not_read_from_the_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_service_account_token(tmp_path, monkeypatch)
    _with_runner_resolver(tmp_path, monkeypatch)
    cluster = FakeCluster()
    cluster.service_dns_ip = None
    environment = _environment(tmp_path, cluster)
    environment.kube_context = "remote-cluster"

    with pytest.raises(RuntimeError, match="cluster_dns_ip"):
        await environment.cluster_dns_probe_target()


async def test_missing_cilium_refuses_a_restricted_trial_before_creating_its_pod(
    tmp_path: Path,
) -> None:
    """A missing Cilium CRD has an actionable error and never launches the trial."""
    cluster = FakeCluster()
    cluster.cilium_enabled = False
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)

    with pytest.raises(RuntimeError, match="Cilium"):
        await environment.start(False)

    assert cluster.pods == {}


def _not_found_with_body(body: str) -> k8s_client.ApiException:
    error = k8s_client.ApiException(status=404, reason="Not Found")
    error.body = body
    return error


async def test_missing_cilium_crd_body_raises_the_cilium_refusal_before_pod_creation(
    tmp_path: Path,
) -> None:
    error = _not_found_with_body("404 page not found\n")
    cluster = FakeCluster(cilium_create_error=error)
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)

    with pytest.raises(RuntimeError, match="Cilium") as refused:
        await environment.start(False)

    assert refused.value.__cause__ is error
    assert cluster.pods == {}


async def test_missing_namespace_status_body_reraises_the_original_api_exception(
    tmp_path: Path,
) -> None:
    error = _not_found_with_body(
        '{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure",'
        + '"message":"namespaces \\"no-such-ns\\" not found","reason":"NotFound",'
        + '"details":{"name":"no-such-ns","kind":"namespaces"},"code":404}'
    )
    cluster = FakeCluster(cilium_create_error=error)
    environment = _environment(tmp_path, cluster, baseline=NetworkMode.NO_NETWORK)

    with pytest.raises(k8s_client.ApiException) as raised:
        await environment.start(False)

    assert raised.value is error
    assert cluster.pods == {}


@pytest.mark.parametrize(
    ("cluster_dns_ip", "service_dns_ip"),
    [
        ("127.0.0.1", "10.96.0.10"),
        ("kube-dns.example", "10.96.0.10"),
        ("10.96.0.0/24", "10.96.0.10"),
        ("0.0.0.0", "10.96.0.10"),
        (None, "None"),
    ],
    ids=["loopback", "hostname", "cidr", "unspecified", "headless-service"],
)
async def test_invalid_cluster_dns_target_refuses_before_creating_a_pod(
    tmp_path: Path, cluster_dns_ip: str | None, service_dns_ip: str
) -> None:
    cluster = FakeCluster()
    cluster.service_dns_ip = service_dns_ip
    environment = _environment(
        tmp_path,
        cluster,
        baseline=NetworkMode.NO_NETWORK,
        cluster_dns_ip=cluster_dns_ip,
    )

    with pytest.raises(RuntimeError, match="cluster_dns_ip"):
        await environment.start(False)

    assert cluster.calls == []
    assert cluster.pods == {}
