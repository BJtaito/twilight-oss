# WSL2, Docker, and VM plugin executors

TWILIGHT `0.1.0a62` routes a plugin with `runtime=wsl`, `docker`, or `vm` through
a dedicated executor. These runtimes are opt-in. Selecting a plugin is not
authorization: every run also requires `--approve-isolated-execution` or the
matching GUI checkbox. A plugin that declares active risk, network, target
write, or target execution still requires the independent risk approval.
Analysis Policies record the observed approval state but never store or restore
it for a later run.

The Host Tool Manager does not install tools into an isolated runtime. The
declared WSL2 distribution, immutable Docker image, or VM snapshot must already
contain the guest executable.

## Shared contract

- The manifest must contain a runtime-specific `executor` object. Unknown and
  cross-runtime fields are rejected.
- Host environment variables requested through `environment` are rejected for
  isolated runtimes. The guest receives only fixed TWILIGHT identity values and
  a bounded default environment.
- A local target must be a regular non-symbolic-link file. It is copied to the
  run directory before launch. The original path is not passed as the guest
  target.
- Target write and target execution permissions apply only to that staged copy.
- HTTP(S) targets still pass the normal public/private address scope check
  before executor launch.
- Network is disabled by default. Enabling it requires
  `permissions.network=true`, a non-read-only risk, and fresh risk approval.
  Enabled networking is not a destination allowlist; the plugin and operator
  must still stay inside the authorized scope.
- Commands are argument arrays executed with `shell=False`. Standard input is
  closed, stdout and stderr are bounded for preview but preserved in full, and
  a host timeout terminates the launcher process tree.
- `run.json` records the host launcher command, guest command, runtime,
  approvals, backend status, requested controls, limitations and VM
  attestation. It does not claim the external runtime itself is trustworthy.

Isolated generated artifacts are written below
`workspace/runs/<run>/artifacts/`. `executor-input/target` is the staged input.
The original file is never mounted into Docker or offered to the VM adapter.

## WSL2

```json
{
  "runtime": "wsl",
  "executable": "scanner",
  "arguments": ["--json", "{target}"],
  "environment": [],
  "executor": {
    "distribution": "Ubuntu-24.04"
  }
}
```

Readiness requires `wsl.exe`, the exact named distribution, `unshare`,
`timeout`, and permission to create a fresh user and network namespace. The
probe runs a bounded `true` process inside that namespace. Offline commands use
the same user/network namespace and a minimal `env -i` environment. A
network-enabled manifest keeps the user namespace but does not request a new
network namespace.

`wslpath` translates only the staged target and artifact paths. This is not a
complete WSL filesystem sandbox: the selected distribution and its normal
host-drive mounts remain reachable if the guest process discovers them.
DrvFS permission behavior also means the staged copy does not prove
non-execution or read-only enforcement inside WSL; it protects the original
file boundary.
TWILIGHT records that limitation instead of describing WSL as equivalent to a
VM. Early cancellation terminates the Host launcher on a best-effort basis;
the in-guest `timeout` remains the final bound if a distribution does not end
the attached process immediately.

## Docker

```json
{
  "runtime": "docker",
  "executable": "scanner",
  "arguments": ["--output", "{output_json}", "{target}"],
  "environment": [],
  "executor": {
    "image": "registry.example/scanner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "memory_mb": 1024,
    "cpu_count": 1,
    "pids_limit": 256,
    "user": "65534:65534"
  }
}
```

The image reference must be `name@sha256:<64 lowercase hex>`. Readiness checks
the daemon and requires that exact reference to exist locally. The run command
uses `--pull never`; TWILIGHT never downloads an image as a side effect of
plugin discovery or execution.

The container uses:

- `--read-only`, a bounded temporary `/tmp`, and a separate writable artifact
  mount;
- `--cap-drop ALL` and `no-new-privileges`;
- a numeric non-root `uid:gid`;
- memory, CPU, and process-count limits;
- a read-only staged input mount unless target-write permission was approved;
- `--network none` unless the manifest and current run approved networking;
- an exact per-run name so timeout/cancellation cleanup targets only that
  ephemeral container.

These flags do not verify image contents or signatures. The Docker daemon, host
kernel, container runtime, and locally stored image remain trusted external
components.

## Isolated VM adapter

```json
{
  "runtime": "vm",
  "executable": "sample-runner",
  "arguments": ["{target}"],
  "risk": "executes_target",
  "permissions": {"target_execution": true},
  "environment": [],
  "executor": {
    "adapter": "twilight-vm-adapter",
    "profile": "malware-lab",
    "snapshot": "clean-v1"
  }
}
```

TWILIGHT is hypervisor-neutral and does not bundle a privileged hypervisor
adapter. A configured adapter must implement these shell-free commands:

```text
ADAPTER probe --profile PROFILE --snapshot SNAPSHOT --json
ADAPTER run --profile PROFILE --snapshot SNAPSHOT \
  --request REQUEST.json --attestation executor-attestation.json
ADAPTER cancel --request REQUEST.json
```

The request fixes its canonical SHA-256, guest command, timeout, network mode,
staged input/output exchange, profile, snapshot, and required claims. The
adapter must return protocol exit code zero and write a JSON attestation:

```json
{
  "document_type": "twilight-vm-executor-attestation",
  "schema_version": "1.0",
  "request_digest": "<matching request digest>",
  "status": "completed",
  "tool_exit_code": 0,
  "snapshot_restored": true,
  "network_mode": "disabled",
  "original_target_mounted": false,
  "target_mode": "read_only_staged_copy",
  "target_execution": true,
  "message": "clean snapshot restored"
}
```

TWILIGHT re-hashes the request after execution and rejects a missing, changed,
linked, oversized, malformed, or mismatched attestation. It also rejects a
snapshot/network/original-mount/target-mode/target-execution claim that differs
from the request.

This is a provider adapter contract, not remote hardware attestation. The
adapter, hypervisor, base image, snapshot state, guest telemetry, and
attestation truthfulness remain trusted. A provider-specific adapter should
apply its own signed-image, snapshot-integrity, host-network, and guest-output
controls.

## Availability and diagnosis

`twilight doctor --json` reports generic WSL2 and Docker readiness and explains
why VM readiness is plugin-specific. `twilight plugins list` and `inspect`
perform the exact per-manifest check, including the WSL2 distribution, local
Docker image digest, or VM adapter/profile/snapshot.

`external_gui` remains a declaration-only runtime and is explicitly unavailable
through the Safe Runner.
