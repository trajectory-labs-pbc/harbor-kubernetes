# harbor-kubernetes

`harbor-kubernetes` is a public [Harbor](https://github.com/harbor-framework/harbor)
environment extension. It runs each Harbor trial as one Kubernetes pod from the task's
`[environment].docker_image`, and carries Harbor's commands and file transfers over
Kubernetes exec. Uploads use 64 KiB stdin frames so a large artifact does not require
the API server to accept one artifact-sized WebSocket frame. Receivers consume the
advertised byte count rather than waiting for stdin EOF, and reject short input. A
receiver also reads the whole advertised byte count when one of its steps fails, so a
failed upload fails at once rather than waiting on input that nobody reads.
The receiver stages uploaded directory archives in a temporary file to verify their
length before extraction.

On the runner, regular file uploads with a known size read the source directly.
Readable sources without a usable size, such as `/proc/version`, stage their data
on disk to count the bytes. Directory uploads stage a tar archive on disk.
Downloads stage the received data on disk and write the destination
only after the remote command succeeds. Set the runner's `TMPDIR` to a disk-backed
directory with room for the temporary files of all concurrent transfers. File data
moves in bounded chunks, but `exec()` still returns stdout and stderr in memory as
an `ExecResult`.

Each exec stream closes on a dedicated thread, so a close that waits for the
server does not hold the event loop. When a command is cancelled while its exec is still
opening, the stream that opens later is closed the same way, even after the event loop
has ended.

Commands with no timeout (including `timeout_sec=0`) or a timeout over 120 seconds
run detached in the main container. A lost exec connection does not stop the
command. The runner reconnects to check its status and read its output. The
connection and HTTP upgrade are time-bounded. Each complete WebSocket frame
renews the read timeout, so output can take longer than one interval to arrive.
An idle connection or an incomplete frame that takes too long still times out.
A positive timeout of 120 seconds or less uses one attached exec.

For timed commands with process-group cleanup, the launcher reads a monotonic
clock before it starts GNU `timeout`. The wrapper adds the timeout to that
sample to get its deadline. SIGTERM before that deadline ends the wrapper by
signal. At or after the deadline, SIGTERM makes the wrapper wait while a process
in the command's group still runs. GNU `timeout` can then send SIGKILL at the end
of the grace period. If all processes end on SIGTERM, GNU `timeout` returns
`124` without waiting for the grace period.

Attached exec, detached exec, and the no-network DNS probe require Bash and GNU
`timeout`. Detached exec also requires GNU `dd` with `iflag=count_bytes`, GNU
`stat` with `-c`, `mv` with `-T`, and util-linux `setsid --wait` and `flock -E/-w`.

For `timeout`, `dd`, and `stat`, harbor-kubernetes first looks up the ordinary
name on the root container's `PATH`, then tries `gnutimeout`, `gnudd`, or
`gnustat` if the ordinary executable is absent or not GNU. An executable
qualifies if `LC_ALL=C <executable> --version` exits successfully and the first
line of stdout contains `(GNU coreutils)`. For `dd` only, a line starting with
`dd (coreutils) ` also qualifies.
The runner selects absolute paths before applying the task's working directory,
user, or environment and uses those paths throughout the exec or probe.
The DNS probe uses the same `timeout` executable for both limits. The inner
four-second limit covers the launcher and the TCP connection attempt. The outer
limit covers the full probe.
The probe reports `CLOSED` only if the attempt fails or is still running when
the inner limit expires. A failed connection still counts if the launcher
later times out. If the inner limit expires before the attempt starts, the
probe reports an error.
If no GNU executable qualifies, the command or DNS probe fails before it starts
and reports the missing tool.

Detached non-root commands use `su --session-command` and `/bin/bash`.
Timed attached non-root commands use the same option if `su` supports it.
This applies the image's PAM environment and limits without moving the command
to a different process group. Numeric IDs need `getent` to look up the account name.

If `su` lacks `--session-command`, attached exec uses `su -c` and does not
guarantee cleanup of the task user's process group. Detached exec refuses the
command before it starts.

GNU `timeout` stays outside `su`, so the task user does not need access to
the selected tool on the root `PATH`. To wait for the group, the timeout wrapper
reads Linux `/proc` for live members and uses `sleep` between checks.
An ordinary exit, even an explicit `exit 124`, returns without waiting for any
background processes and leaves them running.

Detached commands store their state under `/run/harbor-kubernetes` in the main
container. The image must provide `/run`. The directory must be writable by root
but not by task users. The runner accepts only a root-owned state directory with
mode `0700`. Clearing `/tmp` does not affect this state.

The runner waits for the lease to publish a single-use launch permit and checks
that it is a root-owned directory with mode `0700`. Cancellation can revoke the
permit before start, and an unused permit expires. If the supervisor fails to
save the result or the command directory disappears, the runner reports an error.
If a status or output read finds no state, the runner checks whether the pod or
main container was replaced before it reports missing state.

On cancellation or a client timeout, the runner checks the pod and main
container before each signal request. Once it has the start mark, the signal
script uses only the recorded process identities and `/proc`. It does not need
the command directory, the state root, `/run`, or the supervisor.

Before SIGTERM, the runner takes a snapshot of group members. The SIGTERM
request refreshes it, and the runner keeps the earlier snapshot in case the
reply is lost. The runner retries either signal within a short budget and waits
locally for the grace period after the SIGTERM operation before requesting
SIGKILL. Each attempt requires a matching group leader or, if the leader is
gone, a recorded member with the same PID, start time, session, and process
group. Cleanup is separate and removes state only through validated paths.
Before it has a start mark, the runner warns and leaves the command directory
intact if it cannot validate the mark or confirm that none exists. If it cannot
acquire the launch lock, the warning reports that failure.

The package has no dependency on a particular Harbor host. It works with a normal
`harbor run` from a machine that has Kubernetes credentials, as well as from a service
running inside a cluster.

## Install

Install the package into the environment that runs Harbor:

```bash
uv tool install harbor --with 'harbor-kubernetes @ git+https://github.com/sjawhar/harbor-kubernetes'
```

If you manage Harbor as a project dependency, install the `harbor` extra instead:

```bash
uv add 'harbor-kubernetes[harbor] @ git+https://github.com/sjawhar/harbor-kubernetes'
```

It is tested with Harbor 0.23.0 and 0.24.0 on Python 3.12 or newer.
The Python Kubernetes client must be 30.1.0 or newer for binary WebSocket frames.

## Job configuration

Configure the environment at the Harbor job level:

```json
{
  "environment": {
    "import_path": "harbor_kubernetes:KubernetesEnvironment",
    "kwargs": {
      "namespace": "harbor-trials",
      "kube_context": "my-cluster",
      "runtime_class_name": "gvisor",
      "pod_labels": {"app.kubernetes.io/part-of": "harbor"},
      "annotations": {"example.com/owner": "evaluation-team"},
      "image_pull_policy": "IfNotPresent",
      "pod_ready_timeout_sec": 900,
      "ephemeral_storage_request": "8Gi",
      "ephemeral_storage_limit": "16Gi"
    }
  }
}
```

`namespace` is required. `runtime_class_name`, labels, annotations, image-pull policy,
timeout, and ephemeral-storage quantities are optional pod settings.

`kube_context` names a context of the kubeconfig: the files that `KUBECONFIG` names,
or `~/.kube/config` when `KUBECONFIG` is not set. When `kube_context` is set, the
environment uses that context, also when Harbor runs in a pod that has an in-cluster
service-account token. The context, not the token, then gives the cluster and the
credential. If the kubeconfig does not hold that context, the environment
refuses the trial before it makes a Kubernetes API call. The error names the context
and the kubeconfig files that it read. The environment also refuses the trial when a
kubeconfig file cannot be opened or cannot be parsed as a kubeconfig, and when
`KUBECONFIG` names no file. These errors also name the context.

When `kube_context` is not set, a job that runs in a pod with a mounted
service-account token uses that token and acts in the pod's own cluster. In such a
pod, `KUBECONFIG` alone does not change the cluster. Elsewhere, the job uses the
current context of the kubeconfig.

A public Harbor task creates no network-policy object. Set
`allow_public_network: false` to reject public task phases instead. Restricted
`no-network` and `allowlist` phases create one CiliumNetworkPolicy per trial. The
policy is created before the pod, is updated in place for phase switches, and is
deleted only after the pod is gone. Those modes require a cluster serving
`ciliumnetworkpolicies.cilium.io`; the package refuses a restricted trial before it
creates a pod when Cilium is absent. Allowlists accept only IP addresses and CIDRs.

The no-network convergence check needs the address of the cluster DNS. Set
`cluster_dns_ip` to give that address, for example when the cluster DNS Service is not
`kube-system/kube-dns`. Without `cluster_dns_ip`, a job that uses the in-cluster
service-account token reads the first non-loopback nameserver of the runner's resolver.
Every other job, a job with `kube_context` included, reads the ClusterIP of
`kube-system/kube-dns` through its context, so that context needs `get` on that
Service. If the environment cannot find an address, it refuses the trial before it
creates the pod. When the `kube-system/kube-dns` lookup fails, the error says to set
`cluster_dns_ip`.

## Extension points

`KubernetesEnvironment` has public methods for a host integration that needs to add
its own behavior without making this package depend on that host:

- `start(force_build)`, `run_healthcheck(healthcheck)`, and `stop(delete)` implement
  lifecycle hooks; overriding lifecycle methods calls `super()` around host-specific
  behavior.
- `create_trial_directories()` creates Harbor's writable mount targets.
- `resolve_image_mount_reference(reference) -> str` can rewrite an image-volume
  reference for a registry mirror.
- `async cluster_dns_probe_target() -> str` supplies the target for no-network convergence.
- `remote_command(...) -> str` builds the command passed through Kubernetes exec.
- `pod_manifest()` and `network_policy_manifest(network_policy)` expose the two
  Kubernetes manifests a host may extend.

The default pod has no service-account token, disables Kubernetes service-link
variables, runs the container as root while Harbor switches individual commands to
the task user, and mounts image volumes read-only.

When injecting `KubernetesApis`, supply a four-argument `open_exec` for attached
commands and transfers. Detached commands also require `open_exec_bounded`, which
must bound connection setup and the wait for each complete WebSocket frame by
`attempt_timeout_sec`, without imposing a total time limit on responsive reads.
The injected pod reader must accept `_request_timeout` for bounded identity checks.

## Real-cluster end-to-end tests

The real-cluster tests are opt-in and are not part of the unit-test command. They
run stock `harbor run` from the package virtual environment against the supplied
kubeconfig context. The context needs permission to create and delete a namespace
and must serve CiliumNetworkPolicy for the no-network trial.

Each session creates one `harbor-kubernetes-e2e-<random>` namespace, verifies that
`python:3.13-slim` can pull there before starting Harbor, and deletes the namespace
in teardown even if a trial fails. It waits for the namespace to be gone. The tests
do not create resources outside that namespace.

```bash
uv run pytest tests/e2e -s -vv --e2e --kube-context staging
uv run --with harbor==0.23.0 pytest tests/e2e -s -vv --e2e --kube-context staging
```

Both commands run a public task and a no-network task with the Oracle agent. The
public trial observes no CiliumNetworkPolicy. The no-network trial records its
policy while it runs, confirms the completed environment setup that includes the
package's convergence wait, and makes its `tests/test.sh` fail if TCP to the
package's cluster-DNS address on port 53 remains reachable. The test output prints
each trial's wall time.

To test detached exec from inside the cluster, run these commands in a Kubernetes
Job. The Job must use the `harbor-runner` ServiceAccount by default. Its account
needs permission to create, get, and delete pods and open pod exec streams.
The fixture uses the Job's namespace and `ubuntu:24.04` by default.
Set `HARBOR_E2E_SERVICE_ACCOUNT`, `HARBOR_E2E_NAMESPACE`, or `HARBOR_E2E_IMAGE`
to override those defaults. Use an image that runs as root, meets the detached
exec requirements above, and provides util-linux `su` with PAM and
`--session-command` support and the `nobody` account.
The cluster test helper also needs a command named `timeout` on `PATH`;
production code can use `gnutimeout` instead.
The Job must be able to reach the Kubernetes API, and the test pod must be able
to schedule and pull its image. If placement requires the Job's settings, set
`HARBOR_E2E_RUNNER_POD_NAME` with the Kubernetes downward API from `metadata.name`.
The fixture copies only the runner pod's node selectors, affinity, and tolerations.
It does not need an admin kubeconfig or Cilium.

```bash
uv sync --group dev
uv run --no-sync pytest -q --e2e-in-cluster tests/e2e/test_detach_incluster.py
```

To check that both timeout modes kill processes that ignore SIGTERM as root
and as `nobody`, and that a normal detached exit leaves its background child
alive, set `P1_AGENT_IMAGE` to the published P1 agent image reference by digest.
In the same Job, run:

```bash
HARBOR_E2E_IMAGE="$P1_AGENT_IMAGE" HARBOR_E2E_P1_TIMEOUT=1 \
  uv run --no-sync pytest -q -s --e2e-in-cluster \
  tests/e2e/test_detach_incluster.py::test_p1_agent_timeout_kills_term_ignoring_processes \
  tests/e2e/test_detach_incluster.py::test_p1_agent_task_user_timeout_and_normal_exit
```

To check the attached fallback on an image without `su --session-command`, run
this separate pytest command in the same Job or in a control Job:

```bash
HARBOR_E2E_IMAGE=ubuntu:18.04 HARBOR_E2E_P1_TIMEOUT=0 \
  uv run --no-sync pytest -q -s --e2e-in-cluster \
  tests/e2e/test_detach_incluster.py::test_timed_attached_task_user_uses_legacy_su
```

## Development

```bash
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
uv run pytest -n 4 -q
uv run --with harbor==0.23.0 pytest -n 4 -q
```

For the transfer memory acceptance check, use native Linux with `VmHWM` in
`/proc/self/status`. The check runs all four transfers in separate processes, one
at a time. Each must stay under 64 MiB of peak resident memory growth and preserve
the byte counts and digests. Sampled `VmRSS` is diagnostic only.

The default payload is 256 MiB per transfer. Set `HARBOR_TRANSFER_MIB` for a
whole number of MiB or `HARBOR_TRANSFER_BYTES` for an exact byte count.
`HARBOR_TRANSFER_BYTES` takes precedence if you set both.

Set `TMPDIR` to disk-backed storage with room for three copies of the payload
plus tar and filesystem overhead. Allow at least 25 GiB free for the 8.06 GB run.
Each method has a watchdog of 180 seconds per started GiB, including 180 seconds
for sizes up to 1 GiB. The 8.06 GB run allows 24 minutes per method. If you set
a Job deadline, allow time for all four method limits plus setup and cleanup.

```bash
HARBOR_MEMORY_REQUIRE_VMHWM=1 uv run --no-sync pytest -q -s -k memory
HARBOR_MEMORY_REQUIRE_VMHWM=1 HARBOR_TRANSFER_MIB=1024 uv run --no-sync pytest -q -s -k memory
HARBOR_MEMORY_REQUIRE_VMHWM=1 HARBOR_TRANSFER_BYTES=8060000000 uv run --no-sync pytest -q -s -k memory
```
