# ADR-006 — Container Isolation for Untrusted Workloads

- **Status:** Proposed (implementation checkpoint, local)
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001, ADR-002, ADR-003, ADR-004 (authority boundary), ADR-005 (capability/delegation boundary), `protocol/v0/*.schema.json`, `protocol/SIGNING.md`, `rtc/sandbox/*` (Phase 1 SubprocessSandbox)

## 1. Context

Phase 1 proved the offline sovereignty loop with `SubprocessSandbox`, which is
**explicitly not isolated** (host env, host filesystem, no network restriction).
It is dev/trusted-only. ADR-004/005 established that the coordinator is untrusted
and cannot force execution, but they do not address the *execution backstop*:
once a node **locally authorizes** a workload, untrusted code must not be able to
read the node identity key, exfiltrate data, or escape resource limits.

The `workload.schema.json` already permits `kind ∈ {python_function, ollama_inference, container}`
and `artifact.kind ∈ {inline, content_hash, image_ref}`, so the protocol anticipates
containerized execution. This ADR defines the isolated execution backend behind the
existing `Sandbox` trait.

## 2. Decision

Introduce `ContainerSandbox : Sandbox` (`kind = "container"`) that runs workloads via
the Docker or Podman CLI. Untrusted workloads (`kind == container`, or any workload the
node operator has configured for isolated execution) are executed with hard isolation:

- **Read-only root filesystem** (`--read-only`)
- **No new privileges** (`--security-opt no-new-privileges`)
- **All Linux capabilities dropped** (`--cap-drop ALL`)
- **Non-root user** (`--user 1000:1000`)
- **Network default `none`** (`--network none`) unless the granted delegation explicitly
  permits egress (`granted.network` other than `"none"`)
- **Memory and CPU ceiling** from `granted_capabilities` (`--memory <mb>m`, `--cpus <cores>`)
- **Time limit** via `timeout` on the CLI invocation
- **No host bind mounts** except a scratch workdir (read-write) for artifact I/O;
  the node identity key is never mounted

### 2.1 Fail-closed, never downgrade

**If no container runtime (Docker/Podman) is available, `ContainerSandbox.run` returns a
`failed` result with `error` indicating `container_runtime_unavailable`. It MUST NOT
fall back to `SubprocessSandbox`.** Running untrusted code non-isolated because isolation
was requested-but-unavailable is a security regression, not a graceful degradation.

The node executor (`WorkloadRunner.sandbox_for`) selects the sandbox by workload kind and
a node execution config. When the selected sandbox is `container` and unavailable, the
workload fails closed — the lifecycle still records a hash-chained, signed `Evidence` with
`status=failed` (honest about the failure), never a silently-executed untrusted subprocess.

### 2.2 Backward compatibility

`python_function` workloads continue to default to `SubprocessSandbox` when the node config
`subprocess_dev_allowed: true` (the Phase 1 dev path). This is an explicit operator choice,
not a silent downgrade. An operator may opt `python_function` into isolated execution; if
the runtime is then missing, it fails closed per §2.1.

## 3. Non-goals (this ADR)

- No benchmark execution, registry/heartbeat, scheduler/ranking, transport, marketplace,
  federation networking (these remain deferred per prior checkpoints).
- No Ollama/llama.cpp wiring (ADR-007, next slice).
- No UI (ADR-008, after inference).
- No gVisor/Kata/shim layers; Docker/Podman default seccomp is the isolation floor.
- The container image itself is supplied via `artifact.image_ref` (or `requirements.runtime.image`
  for `python_function`); image provenance/signing is out of scope here.

## 4. Acceptance tests (mechanical)

1. **Availability detection** — with no docker/podman binary on PATH, `ContainerSandbox.available == False`.
2. **Fail-closed** — `run()` when unavailable returns `status=failed`, `error` contains
   `container_runtime_unavailable`, metering zeros, and does **not** execute any code.
3. **Isolation contract** — `_build_run_args` for a `network=none` grant emits
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--network none`,
   `--user 1000:1000`, `--memory <mb>m`, `--cpus <cores>`, and no host bind mount of the
   identity key.
4. **Egress grant** — when `granted.network` permits egress, `--network none` is **not** emitted.
5. **Resource mapping** — `granted.memory_mb` → `--memory`, `granted.cpu_cores` → `--cpus`.
6. **No silent downgrade** — node configured for isolated `python_function` with runtime missing:
   authorized workload executes → `status=failed` (not succeeded, not subprocess-executed);
   `Evidence.status=failed` is hash-chained and signed.
7. **Kind routing** — `kind=container` selects `ContainerSandbox`; `kind=python_function`
   selects per node config; `SubprocessSandbox` still handles `python_function` dev path.

## 5. Invariant preserved

```
Coordinator.propose ≠ Node.authorize ≠ Sandbox.execute
```
Isolation is orthogonal to the authority boundary: even a fully authorized workload
executes inside a dropped-capability, read-only, non-root, network-restricted container.
The coordinator cannot relax isolation; the node operator configures it; absence of the
runtime fails closed.

## 6. Notes on verification environment

This host has no Docker/Podman daemon installed. Tests verify (a) availability detection,
(b) the fail-closed refusal, and (c) the isolation command contract via `_build_run_args`
— the real security-critical logic. Actual container execution requires a daemon and is
out of scope for automated verification here; the implementation invokes the real CLI
(`docker run` / `podman run`) when available.
