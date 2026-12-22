"""One plain Kubernetes pod per Harbor trial."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shlex
import shutil
import stat
import tarfile
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from typing import (
    BinaryIO,
    Final,
    Protocol,
    Required,
    TypedDict,
    TypeGuard,
    Unpack,
    cast,
    override,
)

from harbor.environments.base import BaseEnvironment, ExecResult
from harbor.environments.capabilities import (
    EnvironmentCapabilities,
    EnvironmentResourceCapabilities,
)
from harbor.models.task.config import (
    EnvironmentConfig,
    NetworkMode,
    NetworkPolicy,
    TpuSpec,
)
from harbor.models.trial.config import ResourceMode, ServiceVolumeConfig
from harbor.models.trial.paths import TrialPaths
from kubernetes import client as k8s_client
from kubernetes import config as k8s_config
from kubernetes.config.incluster_config import SERVICE_TOKEN_FILENAME
from kubernetes.config.kube_config import KUBE_CONFIG_DEFAULT_LOCATION, KubeConfigMerger
from kubernetes.stream import ws_client
from urllib3.exceptions import HTTPError

from harbor_kubernetes._async_work import finish_task, run_file_work
from harbor_kubernetes._connection_failure import is_connection_failure
from harbor_kubernetes._coreutils import REQUIRE_GNU_TIMEOUT, timed_command
from harbor_kubernetes._detached_exec import (
    SU_SESSION_COMMAND_PROBE,
    ContainerIdentity,
    DetachedExec,
    DetachedTiming,
)
from harbor_kubernetes._kube_exec import bounded_websocket_call
from harbor_kubernetes.network_policy import (
    CILIUM_POLICY_GROUP,
    CILIUM_POLICY_KIND,
    CILIUM_POLICY_PLURAL,
    CILIUM_POLICY_VERSION,
    DNS_PORT,
    PUBLIC_NETWORK_REFUSAL,
    SESSION_ID_ANNOTATION,
    SESSION_LABEL,
    CiliumNetworkPolicyManifest,
    CiliumPolicyOwnerPatch,
    OwnerReference,
    build_network_policy_manifest,
    validated_pod_labels,
)
from harbor_kubernetes.transport import (
    DIRECTORY_PATH_EXIT,
    DOWNLOAD_DIR_SCRIPT,
    DOWNLOAD_FILE_SCRIPT,
    MISSING_PATH_EXIT,
    TIMEOUT_EXIT_CODE,
    TIMEOUT_KILL_AFTER_SEC,
    UPLOAD_DIR_SCRIPT,
    UPLOAD_FILE_SCRIPT,
    ExecStream,
    KubernetesExecStreamClosedError,
    collect_output,
    decode_output,
    return_code,
    write_directory_archive,
    write_stdin_frames,
)
from harbor_kubernetes.transport import KubernetesPodGoneError as KubernetesPodGoneError

ENVIRONMENT_TYPE: Final = "kubernetes"
CONTAINER_NAME: Final = "main"
DEFAULT_IMAGE_PULL_POLICY: Final = "IfNotPresent"
DEFAULT_POD_READY_TIMEOUT_SEC: Final = 900.0
LOOPBACK_NAMESERVER: Final = "127.0.0.1"
RUNNER_RESOLV_CONF: Final = Path("/etc/resolv.conf")
K8S_NAME_MAX_LENGTH: Final = 63
COMPOSE_FILE_NAME: Final = "docker-compose.yaml"
_ATTACHED_TIMEOUT_MAX_SEC: Final = 120
_EGRESS_CONNECT_TIMEOUT_SEC: Final = 4
POD_START_FAILURES: Final[frozenset[str]] = frozenset(
    {
        "ErrImagePull",
        "ImagePullBackOff",
        "InvalidImageName",
        "CreateContainerConfigError",
        "CreateContainerError",
    }
)


def _object_mapping(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _is_namespace_not_found(error: k8s_client.ApiException) -> bool:
    """Whether a 404 body is Kubernetes' JSON Status for a missing namespace."""
    if error.status != 404 or not isinstance(error.body, str):
        return False
    try:
        document: object = json.loads(error.body)
    except json.JSONDecodeError:
        return False
    if not _object_mapping(document) or document.get("kind") != "Status":
        return False
    details = document.get("details")
    return _object_mapping(details) and details.get("kind") == "namespaces"


class KubernetesEnvironmentKwargs(TypedDict, total=False):
    """The job-level ``environment.kwargs`` accepted by this environment."""

    namespace: Required[str]
    kube_context: str
    runtime_class_name: str
    pod_labels: dict[str, str]
    annotations: dict[str, str]
    image_pull_policy: str
    pod_ready_timeout_sec: float
    ephemeral_storage_request: str
    ephemeral_storage_limit: str
    allow_public_network: bool
    cluster_dns_ip: str


class BaseEnvironmentKwargs(TypedDict, total=False):
    """The standard kwargs passed by Harbor's environment factory."""

    logger: logging.Logger | None
    override_cpus: int | None
    override_memory_mb: int | None
    override_storage_mb: int | None
    override_gpus: int | None
    override_tpu: TpuSpec | None
    cpu_enforcement_policy: ResourceMode
    memory_enforcement_policy: ResourceMode
    persistent_env: dict[str, str] | None
    mounts: list[ServiceVolumeConfig] | None
    network_policy: NetworkPolicy | None
    phase_network_policies: Sequence[NetworkPolicy] | None
    extra_docker_compose: Sequence[Path | str] | None


class KubernetesEnvironmentInitKwargs(
    KubernetesEnvironmentKwargs, BaseEnvironmentKwargs, total=False
):
    """Every keyword ``KubernetesEnvironment.__init__`` accepts after Harbor's positionals."""

    apis: KubernetesApis | None


class PodApi(Protocol):
    """Core Kubernetes API calls used by a trial pod."""

    def create_namespaced_pod(
        self, namespace: str, body: k8s_client.V1Pod
    ) -> k8s_client.V1Pod: ...

    def read_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        _request_timeout: int | tuple[float, float] | None = None,
    ) -> k8s_client.V1Pod: ...

    def delete_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        body: k8s_client.V1DeleteOptions | None = None,
    ) -> object: ...

    def read_namespaced_service(
        self, name: str, namespace: str
    ) -> k8s_client.V1Service: ...


class CiliumPolicyApi(Protocol):
    """Custom-object API calls used by a trial Cilium policy."""

    def create_namespaced_custom_object(
        self,
        group: str,
        version: str,
        namespace: str,
        plural: str,
        body: CiliumNetworkPolicyManifest,
    ) -> object: ...

    def get_namespaced_custom_object(
        self, group: str, version: str, namespace: str, plural: str, name: str
    ) -> object: ...

    def replace_namespaced_custom_object(
        self,
        group: str,
        version: str,
        namespace: str,
        plural: str,
        name: str,
        body: CiliumNetworkPolicyManifest,
    ) -> object: ...

    def patch_namespaced_custom_object(
        self,
        group: str,
        version: str,
        namespace: str,
        plural: str,
        name: str,
        body: CiliumPolicyOwnerPatch,
    ) -> object: ...

    def delete_namespaced_custom_object(
        self,
        group: str,
        version: str,
        namespace: str,
        plural: str,
        name: str,
        *,
        body: k8s_client.V1DeleteOptions | None = None,
    ) -> object: ...


def _policy_metadata(live: object, field: str) -> str:
    """Return a string of a Cilium object's metadata or reject an invalid API response."""
    metadata = live.get("metadata") if _object_mapping(live) else None
    value = metadata.get(field) if _object_mapping(metadata) else None
    if not isinstance(value, str):
        raise RuntimeError(f"live {CILIUM_POLICY_KIND} carries no metadata.{field}")
    return value


def _pod_uid(pod: k8s_client.V1Pod | None) -> str | None:
    metadata = None if pod is None else pod.metadata
    return None if metadata is None else metadata.uid or None


type ExecOpener = Callable[[str, str, list[str], bool], ExecStream]


class BoundedExecOpener(Protocol):
    """An opener that can bound connection and response reads for detached stages."""

    def __call__(
        self,
        pod: str,
        namespace: str,
        command: list[str],
        stdin: bool,
        *,
        attempt_timeout_sec: float,
    ) -> ExecStream: ...


@dataclass(frozen=True)
class KubernetesApis:
    """The Kubernetes APIs one environment instance uses."""

    pods: PodApi
    cilium_policies: CiliumPolicyApi
    open_exec: ExecOpener
    open_exec_bounded: BoundedExecOpener | None = None


def _k8s_name(name: str) -> str:
    """Return a deterministic RFC 1123 resource name."""
    sanitized = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "harbor"
    if len(sanitized) <= K8S_NAME_MAX_LENGTH:
        return sanitized
    digest = sha256(name.encode("utf-8")).hexdigest()[:8]
    prefix = sanitized[: K8S_NAME_MAX_LENGTH - len(digest) - 1].rstrip("-")
    return f"{prefix}-{digest}"


def _validated_cluster_dns_ip(target: str) -> str:
    """Return a non-loopback, specified DNS IP address or reject the configured target."""
    try:
        address = ip_address(target)
    except ValueError as error:
        raise RuntimeError(
            f"cluster_dns_ip must be a non-loopback, specified IP address; got {target!r}"
        ) from error
    if address.is_loopback or address.is_unspecified:
        raise RuntimeError(
            f"cluster_dns_ip must be a non-loopback, specified IP address; got {target!r}"
        )
    return str(address)


_NO_KUBECONFIG_LOCATION: Final = (
    "no kubeconfig location was given because KUBECONFIG names no file"
)


def _kubeconfig_locations(location: str) -> list[str]:
    """Return the files an ``os.pathsep``-joined kubeconfig *location* names.

    The location is split on ``os.pathsep`` and empty entries are dropped. Each entry
    is expanded with ``os.path.expanduser`` and kept as that string, exactly as the
    Kubernetes client reads it: an entry whose ``~`` cannot be expanded (the home of a
    user that does not exist) is kept and does not raise, and the spelling is not
    otherwise changed, so a trailing ``/`` or a leading ``./`` stays.
    """
    return [os.path.expanduser(entry) for entry in location.split(os.pathsep) if entry]


def _require_kube_context(kube_context: str, location: str) -> None:
    """Refuse a kube_context that the kubeconfig files at *location* do not define.

    The files are read the way ``load_kube_config`` reads them (same files, order, and
    merge). The refusal names the context and every file read, which the client's own
    missing-context error does not. Files the client cannot read as a kubeconfig, and a
    location that names no file, are refused the same way.
    """
    locations = _kubeconfig_locations(location)
    if not locations:
        raise k8s_config.ConfigException(
            f"kube_context {kube_context!r} needs a kubeconfig, and "
            + f"{_NO_KUBECONFIG_LOCATION}. Set KUBECONFIG to a kubeconfig file, "
            + "or unset it to use ~/.kube/config."
        )
    looked_for = ", ".join(locations)
    try:
        merger = KubeConfigMerger(location)
        names = (
            None
            if merger.config is None
            else {context.value["name"] for context in merger.config.value["contexts"]}
        )
    except Exception as error:
        # Any error while the client reads the files or while their context names are
        # collected (YAML syntax, document shape, a directory for a file, a file it may
        # not open, a contexts entry that is not a mapping or has no name) means the
        # client cannot read the files as a kubeconfig.
        raise k8s_config.ConfigException(
            f"kube_context {kube_context!r} needs a kubeconfig, and the kubeconfig "
            + f"cannot be read (looked for {looked_for}): {type(error).__name__}: "
            + f"{error}. Correct the file that cannot be read, or set KUBECONFIG."
        ) from error
    if names is None:
        raise k8s_config.ConfigException(
            f"kube_context {kube_context!r} needs a kubeconfig, and no kubeconfig file "
            + f"exists (looked for {looked_for}). Create one, or set KUBECONFIG."
        )
    if kube_context not in names:
        raise k8s_config.ConfigException(
            f"kube_context {kube_context!r} is not a context of the kubeconfig "
            + f"(read {', '.join(merger.paths)}). Name a context that it defines, "
            + "or set KUBECONFIG."
        )


def _needs_user_switch(user: str | int | None) -> TypeGuard[str | int]:
    return user is not None and user not in ("root", 0)


def _su_prefix(user: str | int) -> str:
    if user == "":
        raise ValueError("an empty user names no account: `su ''` would be root")
    if isinstance(user, str) and user.startswith("-"):
        raise ValueError(
            f"user name {user!r} starts with '-': `su` may parse it as an option"
        )
    # Keep the account lookup inside the same shell that calls su.
    if isinstance(user, int):
        lookup = (
            f'account="$(getent passwd {user} | cut -d: -f1)" '
            '&& [ -n "$account" ] '
            f"|| {{ echo 'uid {user} has no account in this image' >&2; "
            "exit 1; }; "
        )
        account = '"$account"'
    else:
        lookup = ""
        account = shlex.quote(user)
    return f"{lookup}su {account} -s /bin/bash"


def _as_user_command(script: str, user: str | int | None, *, same_session: bool) -> str:
    if not _needs_user_switch(user):
        return script
    option = "--session-command" if same_session else "-c"
    return f"{_su_prefix(user)} {option} {shlex.quote(script)}"


def _timed_out_result(timeout_sec: int | None) -> ExecResult:
    return ExecResult(
        stdout=None,
        stderr=f"Command timed out after {timeout_sec} seconds",
        return_code=TIMEOUT_EXIT_CODE,
    )


def _transfer_error(stderr: BinaryIO) -> str:
    stderr.seek(0)
    return decode_output(stderr.read()).strip()


def _stage_upload(data: BinaryIO, staged: BinaryIO) -> int:
    shutil.copyfileobj(data, staged)
    size = staged.tell()
    staged.seek(0)
    return size


def _write_download(data: BinaryIO, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    data.seek(0)
    with target.open("wb") as destination:
        shutil.copyfileobj(data, destination)


def _extract_download(data: BinaryIO, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    data.seek(0)
    with tarfile.open(fileobj=data, mode="r") as archive:
        archive.extractall(target, filter="data")


def _start_close_thread(
    exec_stream: ExecStream,
    on_end: Callable[[BaseException | None], None] | None = None,
) -> None:
    """Start ``exec_stream.close()`` on a daemon thread of its own.

    ``WSClient.close`` waits up to 3 s for the server's close frame, which the server does
    not send while the command still runs, so the close must not hold the event loop. It
    does not run on the loop's default executor either: after a timeout or a cancellation,
    workers there still run ``collect_output`` until their streams close, and when they
    hold every worker a queued close does not start, and a cancellation of its await
    withdraws it. Starting the thread needs no event loop.

    The thread passes what ``close`` raised, or None, to *on_end*. Without *on_end*
    nobody waits for the close, and the thread drops what it raised.
    """

    def close() -> None:
        error: BaseException | None = None
        try:
            exec_stream.close()
        except BaseException as caught:  # noqa: BLE001 - goes to on_end or is dropped
            error = caught
        if on_end is not None:
            on_end(error)

    threading.Thread(target=close, name="exec-stream-close", daemon=True).start()


def _close_on_own_thread(exec_stream: ExecStream) -> asyncio.Future[None]:
    """Start the close of *exec_stream* on a thread of its own; return a future of its end.

    The thread starts before the caller awaits, so no cancellation stops it.
    """
    loop = asyncio.get_running_loop()
    ended: asyncio.Future[None] = loop.create_future()

    def settle(error: BaseException | None) -> None:
        # A loop that has closed has nobody left waiting for the close.
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(_settle_close, ended, error)

    _start_close_thread(exec_stream, settle)
    return ended


def _settle_close(ended: asyncio.Future[None], error: BaseException | None) -> None:
    if ended.done():
        # A second cancellation stopped the wait; the close ended all the same.
        return
    if error is None:
        ended.set_result(None)
    else:
        ended.set_exception(error)


class _ExecStreamHandoff:
    """Decides whether ``_run`` or the ``open_stream`` thread starts the stream's close.

    Cancellation of ``_run`` does not stop ``open_stream`` on its worker thread.
    The event loop can end before the opener returns. The two sides share a lock: a
    cancelled ``_run`` gives the stream up and starts the close of one already published,
    and the worker starts the close of a stream that was given up. Either side only
    starts the close on a dedicated thread; neither calls ``close`` itself or leaves the
    close to the loop.
    """

    def __init__(self) -> None:
        self._lock: threading.Lock = threading.Lock()
        self._stream: ExecStream | None = None
        self._abandoned: bool = False

    def open(self, open_stream: Callable[[], ExecStream]) -> ExecStream:
        """Run ``open_stream``, then publish its stream or start its close.

        The stream goes to ``_run``. If ``abandon`` gave it up first, this instead starts
        its close on a dedicated thread and returns without waiting for the close.
        """
        exec_stream = open_stream()
        with self._lock:
            abandoned = self._abandoned
            if not abandoned:
                self._stream = exec_stream
        if abandoned:
            _start_close_thread(exec_stream)
        return exec_stream

    def abandon(self) -> None:
        """Give the stream up for a cancelled ``_run``.

        If ``open`` already published the stream, this starts its close on a dedicated
        thread, so ``_run`` raises its cancellation without waiting for the close.
        """
        with self._lock:
            self._abandoned = True
            exec_stream = self._stream
            self._stream = None
        if exec_stream is not None:
            _start_close_thread(exec_stream)


class KubernetesEnvironment(BaseEnvironment):
    """Single-pod Harbor environment on any Kubernetes cluster.

    The environment creates a plain pod from a task's prebuilt image and executes commands
    or transfers files over Kubernetes exec. A public trial sends no Cilium request. A
    trial with network rules gets a CiliumNetworkPolicy, so it requires Cilium.
    """

    POLL_INTERVAL_SEC: float = 1.0
    DETACHED_ATTEMPT_TIMEOUT_SEC: float = 5.0
    DETACHED_START_TIMEOUT_SEC: float = 15.0
    DETACHED_POLL_INTERVAL_SEC: float = 1.0
    DETACHED_KILL_GRACE_SEC: float = 1.0
    DETACHED_PERMIT_TTL_SEC: float = 30.0
    DETACHED_OUTAGE_TIMEOUT_SEC: float = 120.0
    DETACHED_RETRY_BACKOFF_SEC: float = 0.5
    DETACHED_RETRY_MAX_BACKOFF_SEC: float = 5.0
    EXEC_CLIENT_SLACK_SEC: float = 15.0
    POLICY_PROBE_INTERVAL_SEC: float = 2.0
    POLICY_CONVERGE_TIMEOUT_SEC: float = 60.0
    POD_DELETE_TIMEOUT_SEC: float = 60.0
    # Whole-object policy replacements retry after a concurrent status update changes
    # the resource version between the read and replace.
    POLICY_REPLACE_ATTEMPTS: int = 5
    EXEC_READY_ATTEMPTS: int = 60
    # An API server that is replaced breaks the connections it held. The delay doubles
    # after each failed attempt, so three attempts wait 1 s and then 2 s.
    API_REQUEST_ATTEMPTS: int = 3
    API_RETRY_BACKOFF_SEC: float = 1.0

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: TrialPaths,
        task_env_config: EnvironmentConfig,
        *,
        namespace: str,
        kube_context: str | None = None,
        runtime_class_name: str | None = None,
        pod_labels: Mapping[str, str] | None = None,
        annotations: Mapping[str, str] | None = None,
        image_pull_policy: str = DEFAULT_IMAGE_PULL_POLICY,
        pod_ready_timeout_sec: float = DEFAULT_POD_READY_TIMEOUT_SEC,
        ephemeral_storage_request: str | None = None,
        ephemeral_storage_limit: str | None = None,
        allow_public_network: bool = True,
        cluster_dns_ip: str | None = None,
        apis: KubernetesApis | None = None,
        **kwargs: Unpack[BaseEnvironmentKwargs],
    ) -> None:
        if not namespace:
            raise ValueError("namespace must name the namespace trial pods run in")
        self.namespace: str = namespace
        self.kube_context: str | None = kube_context
        self.runtime_class_name: str | None = runtime_class_name
        self.pod_labels: dict[str, str] = validated_pod_labels(pod_labels)
        self.annotations: dict[str, str] = dict(annotations or {})
        self.image_pull_policy: str = image_pull_policy
        self.pod_ready_timeout_sec: float = pod_ready_timeout_sec
        self.ephemeral_storage_request: str | None = ephemeral_storage_request
        self.ephemeral_storage_limit: str | None = ephemeral_storage_limit
        self.allow_public_network: bool = allow_public_network
        self.cluster_dns_ip: str | None = cluster_dns_ip
        self.pod_name: str = _k8s_name(session_id)
        self.network_policy_name: str = f"{self.pod_name}-sandbox-egress"
        self._apis_lock: asyncio.Lock = asyncio.Lock()
        self._connected_apis: KubernetesApis | None = apis
        self._pod_started: bool = False
        self._pod_owner: OwnerReference | None = None
        self._pod_create: asyncio.Future[k8s_client.V1Pod] | None = None
        self._policy_uid: str | None = None
        self._cluster_dns_target: str | None = None
        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config,
            **kwargs,
        )

    @staticmethod
    @override
    def type() -> str:
        """Return Harbor's provider type name."""
        return ENVIRONMENT_TYPE

    @classmethod
    @override
    def preflight(cls) -> None:
        """Refuse a run when neither in-cluster credentials nor a kubeconfig exists."""
        if Path(SERVICE_TOKEN_FILENAME).exists():
            return
        kubeconfigs = _kubeconfig_locations(KUBE_CONFIG_DEFAULT_LOCATION)
        if not any(os.path.isfile(path) for path in kubeconfigs):
            searched = (
                f"looked for {', '.join(kubeconfigs)}"
                if kubeconfigs
                else _NO_KUBECONFIG_LOCATION
            )
            raise SystemExit(
                "KubernetesEnvironment needs in-cluster service-account credentials "
                + f"({SERVICE_TOKEN_FILENAME}) or a kubeconfig; found neither "
                + f"({searched})."
            )

    @classmethod
    @override
    def resource_capabilities(cls) -> EnvironmentResourceCapabilities:
        """Advertise Kubernetes CPU and memory request and limit support."""
        return EnvironmentResourceCapabilities(
            cpu_limit=True, cpu_request=True, memory_limit=True, memory_request=True
        )

    @property
    @override
    def capabilities(self) -> EnvironmentCapabilities:
        """Advertise the supported one-pod and Cilium network features."""
        return EnvironmentCapabilities(
            disable_internet=True,
            network_allowlist=True,
            network_allowlist_ipv4_addresses=True,
            network_allowlist_ipv6_addresses=True,
            network_allowlist_ipv4_cidrs=True,
            network_allowlist_ipv6_cidrs=True,
            dynamic_network_policy=True,
            docker_compose=False,
        )

    @override
    def _validate_definition(self) -> None:
        if (self.environment_dir / COMPOSE_FILE_NAME).exists():
            raise ValueError(
                f"{self.type()} runs one container per trial; this task defines a "
                + f"compose environment ({self.environment_dir / COMPOSE_FILE_NAME})."
            )
        if not self.task_env_config.docker_image:
            raise ValueError(
                f"{self.type()} boots prebuilt images only; set [environment] "
                + "docker_image (this provider has no image builder)."
            )

    @override
    def validate_network_policy_support(
        self, network_policy: NetworkPolicy | None = None
    ) -> None:
        """Validate public policy support against the configured host posture."""
        policy = self.network_policy if network_policy is None else network_policy
        if policy.network_mode == NetworkMode.PUBLIC and not self.allow_public_network:
            raise ValueError(PUBLIC_NETWORK_REFUSAL)
        super().validate_network_policy_support(network_policy)

    def _uses_kubeconfig(self) -> bool:
        """Whether credentials come from a kubeconfig, not the pod's service account."""
        return (
            self.kube_context is not None or not Path(SERVICE_TOKEN_FILENAME).exists()
        )

    def _connect(self) -> KubernetesApis:
        """Load credentials and construct isolated Kubernetes API clients."""
        configuration = k8s_client.Configuration()
        if self._uses_kubeconfig():
            if self.kube_context is not None:
                _require_kube_context(self.kube_context, KUBE_CONFIG_DEFAULT_LOCATION)
            k8s_config.load_kube_config(
                config_file=KUBE_CONFIG_DEFAULT_LOCATION,
                context=self.kube_context,
                client_configuration=configuration,
            )
        else:
            k8s_config.load_incluster_config(client_configuration=configuration)
        rest_client = k8s_client.ApiClient(configuration)

        def open_exec(
            pod: str,
            namespace: str,
            command: list[str],
            stdin: bool,
            *,
            attempt_timeout_sec: float | None = None,
        ) -> ExecStream:
            # The generated method rejects capture_all as a keyword. Configure
            # the WebSocket request on this exec's own client instead.
            exec_client = k8s_client.ApiClient(configuration)
            if attempt_timeout_sec is None:
                exec_client.request = partial(
                    ws_client.websocket_call,
                    configuration,
                    binary=True,
                    capture_all=False,
                )
            else:
                exec_client.request = partial(
                    bounded_websocket_call, configuration, attempt_timeout_sec
                )
            api = k8s_client.CoreV1Api(exec_client)
            return cast(
                ws_client.WSClient,
                api.connect_get_namespaced_pod_exec(
                    pod,
                    namespace,
                    command=command,
                    container=CONTAINER_NAME,
                    stderr=True,
                    stdin=stdin,
                    stdout=True,
                    tty=False,
                    _preload_content=False,
                ),
            )

        return KubernetesApis(
            pods=k8s_client.CoreV1Api(rest_client),
            cilium_policies=k8s_client.CustomObjectsApi(rest_client),
            open_exec=open_exec,
            open_exec_bounded=open_exec,
        )

    async def _apis(self) -> KubernetesApis:
        async with self._apis_lock:
            if self._connected_apis is None:
                self._connected_apis = await asyncio.to_thread(self._connect)
            return self._connected_apis

    async def _request[**P, T](
        self, call: Callable[P, T], *args: P.args, **kwargs: P.kwargs
    ) -> T:
        """Make one Kubernetes API request, again when its connection fails.

        The server may have carried out a request whose connection broke, so every call
        made through here must accept the answer a repeat gets: 409 for a create or a
        replace that landed, 404 for a delete that landed. By the time of a repeat another
        object can stand under the same name, so a delete or a patch names the uid it is
        for. Exec does not go through here: its command may already have run.
        """
        return await self._retry(lambda: asyncio.to_thread(call, *args, **kwargs))

    async def _post_pod(self, pod: k8s_client.V1Pod) -> k8s_client.V1Pod:
        """Create the pod, and keep the request in ``_pod_create`` for ``stop``.

        A cancellation does not stop a request that is on its worker thread.
        """
        apis = await self._apis()

        def attempt() -> Awaitable[k8s_client.V1Pod]:
            self._pod_create = asyncio.ensure_future(
                asyncio.to_thread(
                    apis.pods.create_namespaced_pod, namespace=self.namespace, body=pod
                )
            )
            return asyncio.shield(self._pod_create)

        return await self._retry(attempt)

    async def _retry[T](self, request: Callable[[], Awaitable[T]]) -> T:
        delay = self.API_RETRY_BACKOFF_SEC
        for attempt in range(1, self.API_REQUEST_ATTEMPTS):
            try:
                return await request()
            except HTTPError as error:
                if not is_connection_failure(error):
                    raise
                self.logger.warning(
                    "Kubernetes API connection failed on attempt %d of %d; "
                    + "retrying in %.1fs: %r",
                    attempt,
                    self.API_REQUEST_ATTEMPTS,
                    delay,
                    error,
                )
            await asyncio.sleep(delay)
            delay *= 2
        return await request()

    def resolve_image_mount_reference(self, reference: str) -> str:
        """Return an image-volume reference; subclasses may rewrite it for their registry."""
        return reference

    def pod_manifest(self) -> k8s_client.V1Pod:
        """Return the pod manifest created for this trial."""
        image = self.task_env_config.docker_image
        if not image:
            raise ValueError(f"{self.type()} boots prebuilt images only")
        requests: dict[str, str] = {}
        limits: dict[str, str] = {}
        cpu_request = self._resource_request_value(
            "cpu", auto_mode=ResourceMode.GUARANTEE
        )
        cpu_limit = self._resource_limit_value("cpu", auto_mode=ResourceMode.GUARANTEE)
        memory_request = self._resource_request_value(
            "memory", auto_mode=ResourceMode.GUARANTEE
        )
        memory_limit = self._resource_limit_value(
            "memory", auto_mode=ResourceMode.GUARANTEE
        )
        if cpu_request is not None:
            requests["cpu"] = str(cpu_request)
        if cpu_limit is not None:
            limits["cpu"] = str(cpu_limit)
        if memory_request is not None:
            requests["memory"] = f"{memory_request}Mi"
        if memory_limit is not None:
            limits["memory"] = f"{memory_limit}Mi"
        if self.ephemeral_storage_request is not None:
            requests["ephemeral-storage"] = self.ephemeral_storage_request
        elif (storage_mb := self._effective_storage_mb) is not None:
            requests["ephemeral-storage"] = f"{storage_mb}Mi"
        if self.ephemeral_storage_limit is not None:
            limits["ephemeral-storage"] = self.ephemeral_storage_limit
        volumes, volume_mounts = self._image_volumes()
        return k8s_client.V1Pod(
            api_version="v1",
            kind="Pod",
            metadata=k8s_client.V1ObjectMeta(
                name=self.pod_name,
                namespace=self.namespace,
                labels={**self.pod_labels, SESSION_LABEL: self.pod_name},
                annotations={
                    **self.annotations,
                    SESSION_ID_ANNOTATION: self.session_id,
                },
            ),
            spec=k8s_client.V1PodSpec(
                containers=[
                    k8s_client.V1Container(
                        name=CONTAINER_NAME,
                        image=image,
                        image_pull_policy=self.image_pull_policy,
                        args=["sleep", "infinity"],
                        env=[
                            k8s_client.V1EnvVar(name=name, value=value)
                            for name, value in self._startup_env().items()
                        ],
                        security_context=k8s_client.V1SecurityContext(
                            run_as_user=0, run_as_group=0
                        ),
                        resources=k8s_client.V1ResourceRequirements(
                            requests=requests or None, limits=limits or None
                        ),
                        volume_mounts=volume_mounts or None,
                    )
                ],
                restart_policy="Never",
                automount_service_account_token=False,
                enable_service_links=False,
                runtime_class_name=self.runtime_class_name,
                dns_policy="None",
                dns_config=k8s_client.V1PodDNSConfig(nameservers=[LOOPBACK_NAMESERVER]),
                volumes=volumes or None,
            ),
        )

    def _image_volumes(
        self,
    ) -> tuple[list[k8s_client.V1Volume], list[k8s_client.V1VolumeMount]]:
        volumes: list[k8s_client.V1Volume] = []
        volume_mounts: list[k8s_client.V1VolumeMount] = []
        for mount in self._mounts:
            if mount["type"] != "image":
                continue
            name = _k8s_name(f"image{mount['target']}")
            volumes.append(
                k8s_client.V1Volume(
                    name=name,
                    image=k8s_client.V1ImageVolumeSource(
                        reference=self.resolve_image_mount_reference(mount["source"]),
                        pull_policy=DEFAULT_IMAGE_PULL_POLICY,
                    ),
                )
            )
            volume_mounts.append(
                k8s_client.V1VolumeMount(
                    name=name, mount_path=mount["target"], read_only=True
                )
            )
        return volumes, volume_mounts

    def network_policy_manifest(
        self, network_policy: NetworkPolicy
    ) -> CiliumNetworkPolicyManifest | None:
        """Return the Cilium policy manifest for one restricted network mode."""
        if network_policy.network_mode == NetworkMode.PUBLIC:
            return None
        return build_network_policy_manifest(
            namespace=self.namespace,
            pod_name=self.pod_name,
            policy_name=self.network_policy_name,
            pod_labels=self.pod_labels,
            network_policy=network_policy,
            pod_owner=self._pod_owner,
        )

    @override
    async def start(self, force_build: bool) -> None:
        """Create a policy, create the pod, and wait until exec is ready."""
        if force_build:
            raise ValueError(
                f"{self.type()} boots prebuilt images only and cannot force a build"
            )
        if self._requires_dns_probe():
            await self._dns_probe_target()
        await self._apply_policy_object(self.network_policy)
        await self._create_pod()
        self._pod_started = True
        if self.network_policy.network_mode != NetworkMode.PUBLIC:
            await self._own_policy_object()
        await self._wait_for_pod_ready()
        await self._wait_for_exec_ready()
        if self.network_policy.network_mode == NetworkMode.NO_NETWORK:
            await self._wait_for_egress_closed()
        await self.create_trial_directories()
        await self._upload_environment_dir_after_start()

    async def create_trial_directories(self) -> None:
        """Create Harbor writable mount targets before the trial starts."""
        result = await self.ensure_dirs(self._mount_targets(writable_only=True))
        if result is not None and result.return_code != 0:
            raise RuntimeError(
                f"Could not create the trial's directories in pod {self.pod_name}: "
                + (result.stderr or result.stdout or "no output")
            )

    @override
    async def stop(self, delete: bool) -> None:
        """Delete the pod before lifting its policy, or leave both when asked."""
        if delete and self._connected_apis is not None:
            await self._delete_pod_then_policy()

    async def _delete_pod_then_policy(self) -> None:
        settled = await self._settle_pod_create()
        pod = await self._read_pod() if self._pod_owner is None else None
        uid = _pod_uid(pod) if self._pod_owner is None else self._pod_owner["uid"]
        gone = await self._delete_pod(uid)
        self._pod_started = False
        self._pod_owner = None
        if self.network_policy.network_mode == NetworkMode.PUBLIC:
            return
        if not settled:
            raise RuntimeError(
                f"The create of pod {self.pod_name} in {self.namespace} did not end "
                + f"within {self.POD_DELETE_TIMEOUT_SEC:.0f}s, so the pod may still "
                + f"appear; its {CILIUM_POLICY_KIND} {self.network_policy_name} is left "
                + "in place."
            )
        if not gone:
            self.logger.warning(
                "Pod %s in %s was replaced by another; %s %s is left in place for it",
                self.pod_name,
                self.namespace,
                CILIUM_POLICY_KIND,
                self.network_policy_name,
            )
            return
        await self._delete_policy_object()

    async def _settle_pod_create(self) -> bool:
        """Wait for a pod create that a cancellation left running; False if it goes on."""
        if self._pod_create is None:
            return True
        done, _ = await asyncio.wait(
            {self._pod_create}, timeout=self.POD_DELETE_TIMEOUT_SEC
        )
        return bool(done)

    async def _delete_pod(self, uid: str | None) -> bool:
        """Delete the pod *uid*, or any when it is None, and wait until it is gone.

        Returns False when another pod stands under its name, which is left alone.
        """
        apis = await self._apis()
        try:
            await self._request(
                apis.pods.delete_namespaced_pod,
                name=self.pod_name,
                namespace=self.namespace,
                body=k8s_client.V1DeleteOptions(
                    grace_period_seconds=0,
                    propagation_policy="Orphan",
                    preconditions=k8s_client.V1Preconditions(uid=uid),
                ),
            )
        except k8s_client.ApiException as error:
            # 404: it is gone. 409: the name is another pod's.
            if error.status not in (404, 409):
                raise
        return await self._wait_for_pod_gone(uid)

    @override
    async def _apply_network_policy(self, network_policy: NetworkPolicy) -> None:
        if network_policy.network_mode == NetworkMode.NO_NETWORK:
            await self._dns_probe_target()
        await self._apply_policy_object(network_policy)
        if self._pod_started and network_policy.network_mode == NetworkMode.NO_NETWORK:
            await self._wait_for_egress_closed()

    async def _apply_policy_object(self, network_policy: NetworkPolicy) -> None:
        desired = self.network_policy_manifest(network_policy)
        if desired is None:
            if self._pod_started:
                await self._delete_policy_object()
            return
        apis = await self._apis()
        try:
            created = await self._request(
                apis.cilium_policies.create_namespaced_custom_object,
                group=CILIUM_POLICY_GROUP,
                version=CILIUM_POLICY_VERSION,
                namespace=self.namespace,
                plural=CILIUM_POLICY_PLURAL,
                body=desired,
            )
        except k8s_client.ApiException as error:
            if error.status == 404 and not _is_namespace_not_found(error):
                raise RuntimeError(
                    f"{CILIUM_POLICY_KIND} is unavailable: restricted Harbor trials "
                    + "require Cilium on the target cluster."
                ) from error
            if error.status != 409:
                raise
            # In place, never delete-and-create: the gap between the two would leave the
            # pod under no policy of its own. A custom resource is replaced only at the
            # resourceVersion it holds, and a status update can change that version
            # between the read and replace.
            for attempt in range(1, self.POLICY_REPLACE_ATTEMPTS + 1):
                live = await self._request(
                    apis.cilium_policies.get_namespaced_custom_object,
                    group=CILIUM_POLICY_GROUP,
                    version=CILIUM_POLICY_VERSION,
                    namespace=self.namespace,
                    plural=CILIUM_POLICY_PLURAL,
                    name=self.network_policy_name,
                )
                desired["metadata"]["resourceVersion"] = _policy_metadata(
                    live, "resourceVersion"
                )
                try:
                    await self._request(
                        apis.cilium_policies.replace_namespaced_custom_object,
                        group=CILIUM_POLICY_GROUP,
                        version=CILIUM_POLICY_VERSION,
                        namespace=self.namespace,
                        plural=CILIUM_POLICY_PLURAL,
                        name=self.network_policy_name,
                        body=desired,
                    )
                except k8s_client.ApiException as replace_error:
                    if (
                        replace_error.status != 409
                        or attempt == self.POLICY_REPLACE_ATTEMPTS
                    ):
                        raise
                else:
                    self._policy_uid = _policy_metadata(live, "uid")
                    return
        else:
            self._policy_uid = _policy_metadata(created, "uid")

    async def _own_policy_object(self) -> None:
        """Name the trial pod as its policy owner without changing the policy.

        A JSON merge patch of ``metadata.ownerReferences`` carries no resource version,
        so a Cilium status update cannot turn the owner update into a stale-version
        conflict. It carries the policy's uid, which the API server refuses to change, so
        the patch fails on another policy under the same name. The policy spec and labels remain as the first apply wrote them. If
        the policy is gone, write it again with the pod owner included.
        """
        if self._pod_owner is None or self._policy_uid is None:
            raise RuntimeError(
                f"Pod {self.pod_name} or its {CILIUM_POLICY_KIND} has no uid recorded, "
                + "so the policy cannot name the pod as owner."
            )
        apis = await self._apis()
        patch: CiliumPolicyOwnerPatch = {
            "metadata": {
                "uid": self._policy_uid,
                "ownerReferences": [self._pod_owner],
            }
        }
        try:
            await self._request(
                apis.cilium_policies.patch_namespaced_custom_object,
                group=CILIUM_POLICY_GROUP,
                version=CILIUM_POLICY_VERSION,
                namespace=self.namespace,
                plural=CILIUM_POLICY_PLURAL,
                name=self.network_policy_name,
                body=patch,
            )
        except k8s_client.ApiException as error:
            if error.status != 404:
                raise
            await self._apply_policy_object(self.network_policy)

    async def _delete_policy_object(self) -> None:
        apis = await self._apis()
        try:
            if self._policy_uid is None:
                live = await self._request(
                    apis.cilium_policies.get_namespaced_custom_object,
                    group=CILIUM_POLICY_GROUP,
                    version=CILIUM_POLICY_VERSION,
                    namespace=self.namespace,
                    plural=CILIUM_POLICY_PLURAL,
                    name=self.network_policy_name,
                )
                self._policy_uid = _policy_metadata(live, "uid")
            await self._request(
                apis.cilium_policies.delete_namespaced_custom_object,
                group=CILIUM_POLICY_GROUP,
                version=CILIUM_POLICY_VERSION,
                namespace=self.namespace,
                plural=CILIUM_POLICY_PLURAL,
                name=self.network_policy_name,
                body=k8s_client.V1DeleteOptions(
                    preconditions=k8s_client.V1Preconditions(uid=self._policy_uid)
                ),
            )
        except k8s_client.ApiException as error:
            # 404: it is gone. 409: the name is another policy's.
            if error.status not in (404, 409):
                raise
        self._policy_uid = None

    async def _create_pod(self) -> None:
        pod = self.pod_manifest()
        try:
            created = await self._post_pod(pod)
        except k8s_client.ApiException as error:
            if error.status != 409:
                raise
            await self._delete_pod(_pod_uid(await self._read_own_pod(error)))
            try:
                created = await self._post_pod(pod)
            except k8s_client.ApiException as repeated:
                if repeated.status != 409:
                    raise
                # The leftover is gone, so this session's pod is from the create whose
                # connection failed after it landed.
                created = await self._read_own_pod(repeated)
        uid = _pod_uid(created)
        if uid is None:
            raise RuntimeError(
                f"The API server created pod {self.pod_name} but returned no uid for it, "
                + f"so its {CILIUM_POLICY_KIND} cannot name it as owner."
            )
        self._pod_owner = {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": self.pod_name,
            "uid": uid,
        }

    async def _read_own_pod(
        self, conflict: k8s_client.ApiException
    ) -> k8s_client.V1Pod:
        """Return the pod that made a create answer 409, or refuse another session's."""
        apis = await self._apis()
        existing = await self._request(
            apis.pods.read_namespaced_pod, name=self.pod_name, namespace=self.namespace
        )
        metadata = existing.metadata
        owner = (
            None
            if metadata is None
            else (metadata.annotations or {}).get(SESSION_ID_ANNOTATION)
        )
        if owner != self.session_id:
            raise RuntimeError(
                f"Pod {self.pod_name} already exists for Harbor session {owner!r}, "
                + f"not {self.session_id!r}: both fold to one pod name, so it is "
                + "not this trial's to replace."
            ) from conflict
        return existing

    async def _read_pod(
        self, *, attempt_timeout_sec: float | None = None
    ) -> k8s_client.V1Pod | None:
        apis = await self._apis()
        try:
            if attempt_timeout_sec is not None:
                # The detached exec that asks for a bounded read repeats it itself.
                return await asyncio.to_thread(
                    apis.pods.read_namespaced_pod,
                    name=self.pod_name,
                    namespace=self.namespace,
                    _request_timeout=(attempt_timeout_sec, attempt_timeout_sec),
                )
            return await self._request(
                apis.pods.read_namespaced_pod,
                name=self.pod_name,
                namespace=self.namespace,
            )
        except k8s_client.ApiException as error:
            if error.status == 404:
                return None
            raise

    async def _wait_for_pod_gone(self, uid: str | None) -> bool:
        """Wait until the pod *uid* is gone; False when another has taken its name."""
        deadline = time.monotonic() + self.POD_DELETE_TIMEOUT_SEC
        while (pod := await self._read_pod()) is not None:
            if uid is not None and _pod_uid(pod) != uid:
                return False
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Pod {self.pod_name} in {self.namespace} was not deleted within "
                    + f"{self.POD_DELETE_TIMEOUT_SEC:.0f}s; its {CILIUM_POLICY_KIND} "
                    + f"{self.network_policy_name} is left in place."
                )
            await asyncio.sleep(self.POLL_INTERVAL_SEC)
        return True

    async def _wait_for_pod_ready(self) -> None:
        deadline = time.monotonic() + self.pod_ready_timeout_sec
        while True:
            pod = await self._read_pod()
            if pod is not None and pod.status is not None:
                status = pod.status
                container_statuses = status.container_statuses or []
                if (
                    status.phase == "Running"
                    and container_statuses
                    and all(container.ready for container in container_statuses)
                ):
                    return
                if status.phase in ("Failed", "Succeeded", "Unknown"):
                    raise RuntimeError(
                        f"Pod {self.pod_name} ended before it was ready ({status.phase}): "
                        + (status.message or status.reason or "no reason given")
                    )
                for container in container_statuses:
                    waiting = container.state.waiting if container.state else None
                    if waiting is not None and waiting.reason in POD_START_FAILURES:
                        raise RuntimeError(
                            f"Pod {self.pod_name} cannot start ({waiting.reason}): "
                            + (waiting.message or "no message")
                        )
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Pod {self.pod_name} was not ready within "
                    + f"{self.pod_ready_timeout_sec:.0f}s"
                )
            await asyncio.sleep(self.POLL_INTERVAL_SEC)

    async def _wait_for_exec_ready(self) -> None:
        last_error: Exception | None = None
        for _ in range(self.EXEC_READY_ATTEMPTS):
            try:
                code, _, _ = await self._run(["true"])
            except (k8s_client.ApiException, KubernetesExecStreamClosedError) as error:
                last_error = error
            else:
                if code == 0:
                    return
            await asyncio.sleep(self.POLL_INTERVAL_SEC)
        raise RuntimeError(
            f"Pod {self.pod_name} never accepted an exec "
            + f"({self.EXEC_READY_ATTEMPTS} attempts)"
        ) from last_error

    def _requires_dns_probe(self) -> bool:
        return any(
            policy.network_mode == NetworkMode.NO_NETWORK
            for policy in (self.network_policy, *self._phase_network_policies)
        )

    async def _dns_probe_target(self) -> str:
        if self._cluster_dns_target is None:
            self._cluster_dns_target = await self.cluster_dns_probe_target()
        return self._cluster_dns_target

    async def cluster_dns_probe_target(self) -> str:
        """Return the cluster DNS address used by no-network convergence probes.

        An explicit ``cluster_dns_ip`` wins. The runner's resolver is read only on the
        in-cluster credential path, because it names the DNS of the runner's own
        cluster. Every other path reads the kube-system/kube-dns Service through the
        API.
        """
        if self.cluster_dns_ip is not None:
            return _validated_cluster_dns_ip(self.cluster_dns_ip)
        if not self._uses_kubeconfig():
            try:
                text = RUNNER_RESOLV_CONF.read_text(encoding="utf-8")
            except OSError as error:
                raise RuntimeError(
                    f"cannot read {RUNNER_RESOLV_CONF} to find the cluster DNS for the "
                    + "no-network convergence probe"
                ) from error
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        return _validated_cluster_dns_ip(parts[1])
                    except RuntimeError:
                        continue
            raise RuntimeError(
                f"no non-loopback nameserver in {RUNNER_RESOLV_CONF}; cannot target the "
                + "cluster DNS for the no-network convergence probe"
            )
        apis = await self._apis()
        try:
            service = await self._request(
                apis.pods.read_namespaced_service,
                name="kube-dns",
                namespace="kube-system",
            )
        except k8s_client.ApiException as error:
            raise RuntimeError(
                "cannot read the kube-system/kube-dns Service for the no-network "
                + "convergence probe; set cluster_dns_ip explicitly."
            ) from error
        cluster_ip = None if service.spec is None else service.spec.cluster_ip
        if cluster_ip:
            return _validated_cluster_dns_ip(cluster_ip)
        raise RuntimeError(
            "the kube-system/kube-dns Service has no ClusterIP for the no-network "
            + "convergence probe; set cluster_dns_ip explicitly."
        )

    def _egress_probe_command(self, target: str, timeout_sec: int) -> str:
        address = shlex.quote(f"/dev/tcp/{target}/{DNS_PORT}")
        probe = self.remote_command(
            "printf 'ATTEMPT:' >&3 && "
            + f"if {{ : <{address}; }} 2>/dev/null; then printf OPEN >&3; "
            + "else printf CLOSED >&3; fi",
            cwd=self.task_env_config.workdir,
            env=self._merge_env(None),
            user="root",
        )
        # Reserve 124 for GNU timeout, not a launcher that exits with that status.
        attempt = f"""(
{probe}
)
status=$?
if [ "$status" -eq {TIMEOUT_EXIT_CODE} ]; then
    echo 'Egress probe launcher exited {TIMEOUT_EXIT_CODE}' >&2
    exit 125
fi
exit "$status"
"""
        # The inner timer must signal the whole group, including the hook's Bash.
        # Use fd 3 for connection evidence, separate from the launcher's stdout.
        # Append a terminator so command substitution cannot hide trailing newlines.
        report = f"""\
result=$(
    "$1" -k {TIMEOUT_KILL_AFTER_SEC} {_EGRESS_CONNECT_TIMEOUT_SEC} \\
        sh -c {shlex.quote(attempt)} 3>&1 >/dev/null
    status=$?
    printf .
    exit "$status"
)
status=$?
case "$status:$result" in
    0:ATTEMPT:OPEN.|{TIMEOUT_EXIT_CODE}:ATTEMPT:OPEN.) echo OPEN ;;
    0:ATTEMPT:CLOSED.|{TIMEOUT_EXIT_CODE}:ATTEMPT:CLOSED.|{TIMEOUT_EXIT_CODE}:ATTEMPT:.)
        echo CLOSED ;;
    0:*|{TIMEOUT_EXIT_CODE}:*)
        echo 'Egress probe did not report valid connection evidence' >&2
        exit 125 ;;
    *) exit "$status" ;;
esac
"""
        return (
            REQUIRE_GNU_TIMEOUT
            + f'exec "$gnu_timeout" -k {TIMEOUT_KILL_AFTER_SEC} {timeout_sec} '
            + f'sh -c {shlex.quote(report)} sh "$gnu_timeout"'
        )

    async def _wait_for_egress_closed(self) -> None:
        probe_timeout_sec = 15
        target = await self._dns_probe_target()
        deadline = time.monotonic() + self.POLICY_CONVERGE_TIMEOUT_SEC
        agreeing = 0
        observed = "(never probed)"
        while True:
            probe_command = self._egress_probe_command(target, probe_timeout_sec)
            result = await self._exec_attached(
                probe_command, timeout_sec=probe_timeout_sec
            )
            if result.return_code not in (0, TIMEOUT_EXIT_CODE):
                detail = (result.stderr or "").strip() or (result.stdout or "").strip()
                raise RuntimeError(
                    f"Egress probe for pod {self.pod_name} failed "
                    + f"(exit {result.return_code}): {detail or '(no output)'}"
                )
            observed = (result.stdout or "").strip() or (result.stderr or "").strip()
            agreeing = (
                agreeing + 1 if result.return_code == 0 and observed == "CLOSED" else 0
            )
            if agreeing >= 2:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Egress from pod {self.pod_name} was still not closed "
                    + f"{self.POLICY_CONVERGE_TIMEOUT_SEC:.0f}s after {CILIUM_POLICY_KIND} "
                    + f"{self.network_policy_name} set no-network (last probe: "
                    + f"{observed!r}); refusing to run a phase that requires it."
                )
            await asyncio.sleep(self.POLICY_PROBE_INTERVAL_SEC)

    async def _run(
        self,
        argv: list[str],
        *,
        stdin: tuple[BinaryIO, int] | None = None,
        stdout_sink: BinaryIO | None = None,
        stderr_sink: BinaryIO | None = None,
        attempt_timeout_sec: float | None = None,
    ) -> tuple[int, bytes, bytes]:
        apis = await self._apis()
        args = (self.pod_name, self.namespace, argv, stdin is not None)
        if attempt_timeout_sec is None:
            open_stream = partial(apis.open_exec, *args)
        else:
            if apis.open_exec_bounded is None:
                raise RuntimeError(
                    "Detached exec requires KubernetesApis.open_exec_bounded"
                )
            open_stream = partial(
                apis.open_exec_bounded, *args, attempt_timeout_sec=attempt_timeout_sec
            )
        handoff = _ExecStreamHandoff()
        try:
            exec_stream = await asyncio.to_thread(handoff.open, open_stream)
        except asyncio.CancelledError:
            handoff.abandon()
            raise
        except k8s_client.ApiException as error:
            if error.status == 404:
                raise KubernetesPodGoneError(
                    f"Pod {self.pod_name} no longer exists in {self.namespace}"
                ) from error
            raise
        file_work: asyncio.Task[object] | None = None
        try:
            if stdin is not None:
                source, size = stdin
                file_work = asyncio.create_task(
                    asyncio.to_thread(write_stdin_frames, exec_stream, source, size)
                )
                await asyncio.shield(file_work)
                file_work = None
            collected = asyncio.to_thread(
                collect_output,
                exec_stream,
                stdout_sink=stdout_sink,
                stderr_sink=stderr_sink,
            )
            output: Awaitable[tuple[bytes, bytes]] = collected
            if stdout_sink is not None or stderr_sink is not None:
                receiving = asyncio.create_task(collected)
                file_work = receiving
                output = asyncio.shield(receiving)
            stdout, stderr = await output
        finally:
            try:
                await _close_on_own_thread(exec_stream)
            finally:
                if file_work is not None:
                    await finish_task(file_work)
        return return_code(exec_stream), stdout, stderr

    async def _detached_identity(self, attempt_timeout_sec: float) -> ContainerIdentity:
        async with asyncio.timeout(attempt_timeout_sec):
            pod = await self._read_pod(attempt_timeout_sec=attempt_timeout_sec)
        if pod is None:
            raise KubernetesPodGoneError(
                f"Pod {self.pod_name} no longer exists in {self.namespace}"
            )
        uid = pod.metadata.uid if pod.metadata is not None else None
        containers = pod.status.container_statuses if pod.status is not None else None
        container_id = next(
            (c.container_id for c in containers or () if c.name == CONTAINER_NAME), None
        )
        if not uid or not container_id:
            raise KubernetesPodGoneError(
                f"Pod {self.pod_name} in {self.namespace} has no running main container"
            )
        return uid, container_id

    def _exec_deadline(self, timeout_sec: int | None) -> asyncio.Timeout:
        return asyncio.timeout(
            None
            if timeout_sec is None
            else timeout_sec + TIMEOUT_KILL_AFTER_SEC + self.EXEC_CLIENT_SLACK_SEC
        )

    async def _exec_attached(self, script: str, *, timeout_sec: int) -> ExecResult:
        deadline = self._exec_deadline(timeout_sec)
        try:
            async with deadline:
                code, stdout, stderr = await self._run(["sh", "-c", script])
        except TimeoutError:
            if not deadline.expired():
                raise
            return _timed_out_result(timeout_sec)
        return ExecResult(
            stdout=decode_output(stdout), stderr=decode_output(stderr), return_code=code
        )

    async def _exec_detached(
        self,
        script: str,
        *,
        needs_su: bool,
        deadline: asyncio.Timeout,
        timeout_sec: int | None,
    ) -> ExecResult:
        if (await self._apis()).open_exec_bounded is None:
            raise RuntimeError(
                "Detached exec requires KubernetesApis.open_exec_bounded"
            )
        timing = DetachedTiming(
            attempt_sec=self.DETACHED_ATTEMPT_TIMEOUT_SEC,
            start_sec=self.DETACHED_START_TIMEOUT_SEC,
            poll_sec=self.DETACHED_POLL_INTERVAL_SEC,
            grace_sec=self.DETACHED_KILL_GRACE_SEC,
            permit_sec=self.DETACHED_PERMIT_TTL_SEC,
            outage_sec=self.DETACHED_OUTAGE_TIMEOUT_SEC,
            backoff_sec=self.DETACHED_RETRY_BACKOFF_SEC,
            max_backoff_sec=self.DETACHED_RETRY_MAX_BACKOFF_SEC,
        )
        detached = DetachedExec(
            self._run,
            self._detached_identity,
            timing,
            pod_label=f"{self.pod_name} in {self.namespace}",
        )
        return await detached.run(
            script, needs_su=needs_su, deadline=deadline, timeout_sec=timeout_sec
        )

    def remote_command(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        user: str | int | None = None,
        timeout_sec: int | None = None,
    ) -> str:
        """Build the root or task-user shell command executed through Kubernetes exec."""
        script = f"bash -c {shlex.quote(command)}"
        if env:
            assignments = " ".join(
                shlex.quote(f"{name}={value}") for name, value in env.items()
            )
            script = f"env {assignments} {script}"
        if cwd:
            script = f"cd {shlex.quote(cwd)} && {script}"
        if not timeout_sec:
            return _as_user_command(script, user, same_session=False)
        launch = REQUIRE_GNU_TIMEOUT
        script_word = shlex.quote(script)
        if _needs_user_switch(user):
            # Choose the launcher before starting the task. Legacy su -c can
            # put the task in a different session, so keep its old timeout path.
            # Pass the su prefix and quoted script without exporting variables.
            su_prefix = shlex.quote(_su_prefix(user))
            launch += (
                SU_SESSION_COMMAND_PROBE
                + f"set -- {su_prefix} {shlex.quote(script_word)}\n"
                + "if ! su_supports_session_command; then\n"
                + f'    "$gnu_timeout" -k {TIMEOUT_KILL_AFTER_SEC} {timeout_sec} '
                + 'sh -c "$1 -c $2"\n'
                + "    exit $?\n"
                + "fi\n"
            )
            script_word = '"$1 --session-command $2"'
        # Leave the launch shell in place to report if GNU timeout ends by signal.
        return launch + timed_command(
            script_word, '"$gnu_timeout"', timeout_sec, replace_shell=False
        )

    @override
    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        """Run a command and return both outputs in memory as decoded strings."""
        cwd = cwd or self.task_env_config.workdir
        env = self._merge_env(env)
        user = self._resolve_user(user)
        timeout_sec = timeout_sec or None
        if timeout_sec is not None and timeout_sec <= _ATTACHED_TIMEOUT_MAX_SEC:
            script = self.remote_command(
                command, cwd=cwd, env=env, user=user, timeout_sec=timeout_sec
            )
            return await self._exec_attached(script, timeout_sec=timeout_sec)

        deadline = self._exec_deadline(timeout_sec)
        script = self.remote_command(command, cwd=cwd, env=env)
        try:
            return await self._exec_detached(
                _as_user_command(script, user, same_session=True),
                needs_su=_needs_user_switch(user),
                deadline=deadline,
                timeout_sec=timeout_sec,
            )
        except TimeoutError:
            if not deadline.expired():
                raise
            return _timed_out_result(timeout_sec)

    async def _upload(
        self,
        script: str,
        source: Path,
        target: str,
        data: BinaryIO,
        size: int,
        *script_args: str,
    ) -> None:
        with Path(os.devnull).open("wb") as stdout, tempfile.TemporaryFile() as stderr:
            code, _, _ = await self._run(
                ["sh", "-c", script, "sh", str(size), target, *script_args],
                stdin=(data, size),
                stdout_sink=stdout,
                stderr_sink=stderr,
            )
            if code != 0:
                raise RuntimeError(
                    f"Upload of {source} to {self.pod_name}:{target} failed "
                    + f"(exit {code}): {_transfer_error(stderr)}"
                )

    @override
    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        source = Path(source_path)
        with contextlib.ExitStack() as stack:
            data: BinaryIO = stack.enter_context(source.open("rb"))
            info = os.fstat(data.fileno())
            mode = f"{stat.S_IMODE(info.st_mode):o}"
            size = info.st_size
            if not (stat.S_ISREG(info.st_mode) and size):
                staged = stack.enter_context(tempfile.TemporaryFile())
                size = await run_file_work(partial(_stage_upload, data, staged))
                data = staged
            await self._upload(
                UPLOAD_FILE_SCRIPT, source, target_path, data, size, mode
            )

    @override
    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        source = Path(source_dir)
        if not source.is_dir():
            raise FileNotFoundError(f"{source} is not a directory")
        with tempfile.TemporaryFile() as data:
            await run_file_work(partial(write_directory_archive, source, data))
            size = data.tell()
            data.seek(0)
            await self._upload(UPLOAD_DIR_SCRIPT, source, target_dir, data, size)

    async def _download(
        self,
        script: str,
        source: str,
        missing_message: str,
        finish: Callable[[BinaryIO], None],
    ) -> None:
        with tempfile.TemporaryFile() as data:
            with tempfile.TemporaryFile() as stderr:
                code, _, _ = await self._run(
                    ["sh", "-c", script, "sh", source],
                    stdout_sink=data,
                    stderr_sink=stderr,
                )
                if code == MISSING_PATH_EXIT:
                    raise FileNotFoundError(
                        f"{self.pod_name}:{source} {missing_message}"
                    )
                if code == DIRECTORY_PATH_EXIT:
                    raise IsADirectoryError(f"{self.pod_name}:{source} is a directory")
                if code != 0:
                    raise RuntimeError(
                        f"Download of {self.pod_name}:{source} failed "
                        + f"(exit {code}): {_transfer_error(stderr)}"
                    )
            await run_file_work(partial(finish, data))

    @override
    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        await self._download(
            DOWNLOAD_FILE_SCRIPT,
            source_path,
            "does not exist",
            partial(_write_download, target=Path(target_path)),
        )

    @override
    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        await self._download(
            DOWNLOAD_DIR_SCRIPT,
            source_dir,
            "is not a directory",
            partial(_extract_download, target=Path(target_dir)),
        )
