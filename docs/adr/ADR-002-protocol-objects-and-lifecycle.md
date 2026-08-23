# ADR-002: Protocol Objects, Lifecycle, and Interfaces

- **Status:** Proposed
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001
- **Scope:** Right-to-Compute protocol v0

---

## 1. Context

ADR-001 established the thesis and sovereignty model:

> Coordinator proposes → Node authorizes → Workload executes → Verification determines acceptability → Settlement follows verified work.

This ADR defines the **protocol objects, lifecycle state machine, transport separation, and trait interfaces** that make that principle executable. The objects are the standard; the Python implementation is the first implementation.

All objects are versioned JSON schemas under `protocol/v0/`. Wire format is canonical JSON (sorted keys, UTF-8) for signing; hashes are SHA-256 (with Blake3 as an allowed alternative where noted).

---

## 2. Protocol Objects (v0)

### 2.1 Summary

| # | Object | Owner / Signer | Purpose |
|---|---|---|---|
| 1 | `Node` | Node | Long-lived identity + presence |
| 2 | `Capability` | Node (declared) + Benchmark subsystem (measured) | What this node can do |
| 3 | `Workload` | Developer | What should be computed, within what bounds |
| 4 | `Authorization` | Node | Whether this workload may run here, under what policy |
| 5 | `Execution` | Node | Observation of a run (metering, timings, sandbox config) |
| 6 | `Evidence` | Node | Tamper-evident, hash-chained receipt of the computation |
| 7 | `Verification` | Verifier(s) | Whether the evidence is acceptable under a strategy |
| 8 | `Settlement` | Coordinator (proposes) / Ledger (records) | Credit allocation for verified work |
| 9 | `Voucher` | Issuer (gov/uni/coop) | Authorized purchasing capacity / subsidy |
| 10 | `AuditRecord` | System | Append-only link in the full lifecycle chain |

Every object carries `protocol_version` (e.g. `"rtc/v0"`), `id` (ULID), `created_at` (RFC3339 UTC), and where applicable `prev_hash` for chaining.

### 2.2 `Node`

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "public_key": "ed25519:base64...",
  "display_name": "library-basement-mac",
  "created_at": "2026-08-23T00:00:00Z",
  "software_version": "rtc/0.1.0"
}
```

- Identity is an **Ed25519 keypair** generated locally. Private key never leaves the node, never held by coordinator.
- `Node.id` is derived from the public key (hash), not assigned by coordinator.
- Nodes may rotate keys via a signed rotation record (future, not v0 required).
- Export: node can export its identity + full evidence ledger as a portable bundle.

### 2.3 `Capability`

Two layers — declared and measured — kept distinct:

```json
{
  "protocol_version": "rtc/v0",
  "node_id": "01J...",
  "declared": {
    "cpu": {"cores": 8, "arch": "arm64", "features": ["neon"]},
    "memory": {"total_mb": 32768, "available_mb": 16384},
    "accelerators": [
      {"kind": "mps", "vram_mb": 8192, "compute_capability": "apple_m1_max"}
    ],
    "storage": {"available_mb": 102400},
    "network": {"egress_allowed": false}
  },
  "measured": {
    "cpu_throughput_gflops": 45.2,
    "memory_bandwidth_gbps": 68.0,
    "accelerator_throughput_tflops": 5.1,
    "network_rtt_ms_p50": 12.0,
    "reliability_score": 0.97,
    "availability_7d": 0.92,
    "benchmarked_at": "2026-08-23T01:00:00Z",
    "benchmark_suite_version": "rtc-bench/0.1.0"
  },
  "delegation": {
    "cpu_cores": 4,
    "memory_mb": 8192,
    "accelerator_share": 0.5,
    "max_concurrent_jobs": 2,
    "allowed_runtimes": ["python3.11", "ollama"],
    "network": "none"
  },
  "trust_level": "benchmarked",
  "expires_at": "2026-08-23T02:00:00Z",
  "signature": "ed25519:..."
}
```

- `declared` is self-reported; `measured` is produced by the benchmarking subsystem and signed separately.
- `delegation` is the **owner's explicit grant** — only this slice is schedulable. Defaults to minimal.
- `trust_level`: `unverified` → `benchmarked` → `verified` (history of correct executions) → `attested` (institutional).
- Capabilities expire (default 1h) to handle stale advertisements; scheduler must not dispatch to expired caps.
- Scheduler considers `availability, locality, price, performance, reliability, trust_level` — not just declared specs.

### 2.4 `Workload`

Portable, hardware-agnostic spec. Hardware-specific execution is behind adapters.

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "author_public_key": "ed25519:...",
  "kind": "python_function | ollama_inference | container",
  "requirements": {
    "cpu": {"min_cores": 2, "min_memory_mb": 2048},
    "accelerator": {"kind": "any | cuda | rocm | mps | cpu", "min_vram_mb": 4096, "features": []},
    "runtime": {"name": "python3.11 | ollama", "version_constraint": ">=3.11"},
    "network": "none | egress:allowlist",
    "filesystem": {"read": ["/inputs"], "write": ["/outputs"], "max_output_mb": 512},
    "time_limit_s": 300,
    "max_cost_credits": 100
  },
  "artifact": {
    "kind": "inline | content_hash | image_ref",
    "hash": "sha256:...",
    "uri": "rtc://artifacts/..."
  },
  "inputs": [
    {"name": "prompt", "hash": "sha256:...", "uri": "rtc://inputs/..."}
  ],
  "outputs": {
    "required": [{"name": "result", "kind": "json | bytes | model_output"}],
    "result_hash_algo": "sha256"
  },
  "verification": {
    "strategies": ["deterministic", "redundant:2"],
    "quorum": "all_equal | majority | threshold:0.8",
    "test_vectors": [{"input_hash": "sha256:...", "expected_output_hash": "sha256:..."}]
  },
  "provenance": {
    "created_by": "did:example:alice",
    "purpose": "research inference",
    "license": "MIT"
  },
  "signature": "ed25519:..."
}
```

- `requirements` are constraints the scheduler must satisfy; `artifact` + `inputs` are content-addressed (hash).
- `verification` is explicit and workload-specific — no implicit "matching hashes = correct."
- `max_cost_credits` is a hard cap; scheduler rejects if no worker can satisfy within budget.

### 2.5 `Authorization`

Node-local decision. The coordinator's dispatch is a **proposal**, not a command.

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "workload_id": "01J...",
  "node_id": "01J...",
  "decision": "granted | denied | human_approval_required",
  "policy_matched": "allowlist:sha256:... | deny | human_approval",
  "granted_capabilities": {
    "cpu_cores": 2,
    "memory_mb": 2048,
    "accelerator_share": 0.25,
    "filesystem": {"read": ["/inputs"], "write": ["/outputs"]},
    "network": "none",
    "time_limit_s": 300
  },
  "expires_at": "2026-08-23T00:05:00Z",
  "signature": "ed25519:..."
}
```

- Policy modes: `deny` · `allow` · `allowlist` (hash of workload artifact) · `human_approval` (queued for owner).
- `granted_capabilities` is the **minimum authority necessary** (capability-based, least privilege).
- If `human_approval_required`, the workload waits in the node's CLI approval queue until the owner acts.

### 2.6 `Execution`

Observation produced during/after a run:

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "workload_id": "01J...",
  "node_id": "01J...",
  "authorization_id": "01J...",
  "started_at": "2026-08-23T00:00:10Z",
  "finished_at": "2026-08-23T00:00:45Z",
  "status": "succeeded | failed | timed_out | denied",
  "exit_code": 0,
  "sandbox": {"kind": "docker | podman | subprocess", "image": "rtc/python:3.11"},
  "metering": {
    "cpu_seconds": 12.4,
    "memory_peak_mb": 1024,
    "accelerator_seconds": 8.1,
    "vram_peak_mb": 2048,
    "network_egress_bytes": 0
  },
  "output_hashes": [{"name": "result", "hash": "sha256:..."}]
}
```

- Metering is measured by the node, not self-reported by the workload.

### 2.7 `Evidence`

The tamper-evident receipt. Hash-chained and signed.

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "prev_hash": "sha256:...",
  "workload_id": "01J...",
  "node_id": "01J...",
  "authorization_id": "01J...",
  "execution_id": "01J...",
  "artifact_hash": "sha256:...",
  "input_hashes": ["sha256:..."],
  "output_hashes": [{"name": "result", "hash": "sha256:..."}],
  "metering": {"cpu_seconds": 12.4, "memory_peak_mb": 1024},
  "created_at": "2026-08-23T00:00:46Z",
  "signature": "ed25519:...",
  "hash": "sha256:..."
}
```

- `hash = SHA-256(canonical_json(evidence_without_hash_and_signature))`.
- `prev_hash` links to the previous `Evidence.hash` from the same node, forming a per-node chain. A global chain view is derived by ordering.
- Third parties can reconstruct: *which node, what artifact, what inputs, what outputs*.
- Stored in **SQLite + append-only JSONL**; never mutated after signing.

### 2.8 `Verification`

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "workload_id": "01J...",
  "strategy": "deterministic | redundant | test_vector | challenge_response",
  "evidence_ids": ["01J...", "01J..."],
  "result": "accepted | rejected | inconclusive",
  "details": {
    "output_hashes_match": true,
    "quorum": "2/2",
    "test_vectors_passed": 3
  },
  "verifier_id": "01J...",
  "signature": "ed25519:..."
}
```

- Strategies are **pluggable**. Each workload declares which strategies apply; the verification engine selects verifiers.
- `redundant` requires independent nodes with diverse capabilities where possible (anti-collusion).
- Verification is **not** "hashes match → correct for all workloads." It is "this workload's declared verification policy was satisfied."

### 2.9 `Settlement`

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "workload_id": "01J...",
  "evidence_id": "01J...",
  "verification_id": "01J...",
  "allocations": [
    {"node_id": "01J...", "credits": 42, "reason": "verified_execution"}
  ],
  "created_at": "2026-08-23T00:01:00Z",
  "signature": "ed25519:..."
}
```

- Settlement is **gated on verification**. Unverified evidence does not settle.
- Credits are **accounting entries** (earned/spent/expired), not tokens. Transferable where policy permits. Support expiration, quotas, subsidies, vouchers, cooperative allocation.
- Auditable and exportable per node.

### 2.10 `Voucher`

```json
{
  "protocol_version": "rtc/v0",
  "id": "01J...",
  "issuer_public_key": "ed25519:...",
  "issuer_name": "Example University",
  "holder_public_key": "ed25519:...",
  "credits": 1000,
  "scope": "pool:open | pool:university | pool:coop-42",
  "expires_at": "2027-08-23T00:00:00Z",
  "redeemable_at": ["coordinator:prod", "coordinator:coop-42"],
  "signature": "ed25519:..."
}
```

- Governments, universities, cooperatives issue vouchers via an API; workers redeem them as purchasing capacity.
- Vouchers are bearer-like but scoped and expirable; double-spend prevented by settlement ledger.

### 2.11 `AuditRecord`

A derived, hash-chained view linking the full lifecycle for a workload:

```
AuditRecord { workload_id, node_id, authorization_id, evidence_id, verification_id, settlement_id, prev_hash, hash, signature }
```

Enables `REQUEST → ... → AUDIT` reconstruction by any third party holding the public keys and the ledger.

---

## 3. Lifecycle State Machine

```
                    ┌─────────────┐
                    │   REQUEST   │  Developer creates Workload (signed)
                    └──────┬──────┘
                           ▼
                    ┌─────────────┐
                    │   INTENT    │  Workload declares requirements + verification policy
                    └──────┬──────┘
                           ▼
                    ┌─────────────┐
     ┌──────────────│    PLAN     │  Scheduler matches requirements against Capability registry
     │              └──────┬──────┘  (availability, locality, price, perf, reliability, trust)
     │                     ▼
     │              ┌─────────────┐
     │   ┌──────────│ SCHEDULING  │  Selects candidate node(s); rejects if no fit
     │   │          └──────┬──────┘  or if tightly-coupled requirements exceed network
     │   │                 ▼
     │   │          ┌─────────────┐
     │   │          │AUTHORIZATION│  Node evaluates policy: granted / denied / human_approval
     │   │          └──────┬──────┘  (coordinator proposal has no authority here)
     │   │                 ▼ granted
     │   │          ┌─────────────┐
     │   │          │  DISPATCH   │  Artifact + inputs transferred (content-addressed)
     │   │          └──────┬──────┘
     │   │                 ▼
     │   │          ┌─────────────┐
     │   │          │  EXECUTION  │  Sandbox (Docker/Podman) with least privilege
     │   │          └──────┬──────┘
     │   │                 ▼
     │   │          ┌─────────────┐
     │   │          │ OBSERVATION │  Metering: cpu/mem/vram/net/time
     │   │          └──────┬──────┘
     │   │                 ▼
     │   │          ┌─────────────┐
     │   │          │  EVIDENCE   │  Signed, hash-chained receipt (append-only)
     │   │          └──────┬──────┘
     │   │                 ▼
     │   │          ┌─────────────┐
     │   │          │VERIFICATION │  Pluggable strategies, quorum; may require re-dispatch
     │   └──◄───────└──────┬──────┘  on inconclusive (bounded retries)
     │                     ▼ accepted
     │              ┌─────────────┐
     │              │ SETTLEMENT  │  Credits allocated per verified metering
     │              └──────┬──────┘
     │                     ▼
     │              ┌─────────────┐
     │              │  ARTIFACT   │  Outputs (content-addressed) returned to requestor
     │              └──────┬──────┘
     │                     ▼
     └──────────────►┌─────────────┐
                    │    AUDIT    │  Full provenance reconstructable by third party
                    └─────────────┘

Failure edges (not shown for brevity):
  SCHEDULING → rejected (no fit / network insufficient) → AUDIT (rejected)
  AUTHORIZATION → denied / expired → AUDIT (denied)
  EXECUTION → failed / timed_out → EVIDENCE (failed) → no settlement
  VERIFICATION → rejected → no settlement → optional re-dispatch
  Any stage → crash/partition → local state durable, resumes on reconnect
```

All important transitions are **recoverable after crashes or partitions** (durable embedded DB + append-only records). A node enforces policy and records evidence even while disconnected.

### Distributed workloads

The scheduler explicitly distinguishes:

- **Parallelizable jobs:** batch partitioning, independent inference replicas, expert routing — dispatched as independent `Workload` instances with independent evidence.
- **Tightly coupled jobs:** require shared memory / low-latency interconnect — **rejected** if no suitable tightly-coupled cluster is available. No illusion of pooled VRAM.

For large-model inference, practical strategies (model sharding, tensor/pipeline parallelism where latency permits, batch partitioning, independent replicas) are expressed as **multiple workloads coordinated by the scheduler**, not as one workload magically spanning heterogeneous VRAM.

---

## 4. Transport Separation

```
┌─────────────────────────────────────────┐
│           Protocol (this ADR)           │  Objects, schemas, signing, hashing,
│  Node, Capability, Workload, ...        │  lifecycle, verification, settlement
├─────────────────────────────────────────┤
│          Transport (adapter)            │  HTTP/JSON + OpenAPI (v0)
│  Signed messages over HTTP              │  gRPC / libp2p are future adapters
├─────────────────────────────────────────┤
│         Runtime / Sandbox               │  Docker/Podman/subprocess (adapters)
│         Hardware Adapters               │  CPU / MPS / CUDA / ROCm (adapters)
│         UI / CLI                        │  FastAPI + HTML / rtc CLI (adapters)
└─────────────────────────────────────────┘
```

- Wire format for signing is **canonical JSON** (sorted keys, no whitespace variance).
- HTTP endpoints are versioned (`/api/v0/...`), OpenAPI-documented, and carry `X-RTC-Signature` + `X-RTC-Public-Key` headers.
- No framework (FastAPI, etc.) is part of the protocol. A Rust node speaking the same schemas and signing the same canonical JSON is a conformant peer.

---

## 5. Core Interfaces (Traits)

These are the seams that enable federation, portability, and future Rust interop. The Python reference implementation defines them as abstract base classes; the protocol defines their semantics.

### 5.1 `Coordinator`

```python
class Coordinator(Protocol):
    def register_node(self, node: Node, capability: Capability) -> None: ...
    def heartbeat(self, node_id: str, capability: Capability) -> None: ...
    def submit_workload(self, workload: Workload) -> str: ...  # returns plan_id
    def schedule(self, workload: Workload) -> ScheduleDecision: ...  # find candidates
    def dispatch(self, workload: Workload, node_id: str) -> DispatchProposal: ...
    # Never: execute_on_node, hold_private_key, alter_evidence, prevent_leave
```

### 5.2 `Federation`

```python
class Federation(Protocol):
    def discover_coordinators(self) -> list[CoordinatorInfo]: ...
    def announce(self, coordinator: CoordinatorInfo) -> None: ...
    def sync_registry(self, since: datetime) -> list[Node]: ...  # eventual consistency
```

### 5.3 `Sandbox`

```python
class Sandbox(Protocol):
    def prepare(self, workload: Workload, auth: Authorization) -> SandboxHandle: ...
    def execute(self, handle: SandboxHandle) -> Execution: ...
    def destroy(self, handle: SandboxHandle) -> None: ...
    # Implementations: DockerSandbox, PodmanSandbox, SubprocessSandbox (trusted-only)
```

### 5.4 `HardwareAdapter`

```python
class HardwareAdapter(Protocol):
    kind: str  # "cpu" | "cuda" | "rocm" | "mps"
    def discover(self) -> AcceleratorInfo: ...
    def benchmark(self) -> BenchmarkResult: ...
    def prepare_runtime(self, workload: Workload) -> RuntimeHandle: ...
```

### 5.5 `Verifier`

```python
class Verifier(Protocol):
    strategy: str  # "deterministic" | "redundant" | "test_vector" | "challenge_response"
    def verify(self, workload: Workload, evidences: list[Evidence]) -> Verification: ...
```

### 5.6 `Ledger`

```python
class Ledger(Protocol):
    def append(self, evidence: Evidence) -> None: ...  # hash-chain, append-only, signed
    def verify_chain(self) -> bool: ...
    def export(self, node_id: str) -> bytes: ...  # portable bundle
```

### 5.7 `Accounting`

```python
class Accounting(Protocol):
    def settle(self, verification: Verification, evidence: Evidence) -> Settlement: ...
    def balance(self, node_id: str) -> int: ...
    def redeem_voucher(self, voucher: Voucher) -> None: ...
```

---

## 6. Security Properties of the Interfaces

- `Coordinator.dispatch` returns a `DispatchProposal`; the node independently produces an `Authorization`. There is no `Coordinator.execute` method.
- `Sandbox` enforces least privilege: filesystem, network, process, device, memory, and runtime are all deny-by-default, granted only via `Authorization.granted_capabilities`.
- `Ledger.append` is the only mutation; there is no `update` or `delete`. History is verified via `verify_chain`.
- `Verifier` is selected independently from the worker set where possible (anti-collusion for redundant execution).
- All signed objects include `protocol_version` and are verified against the canonical JSON before any state transition.

---

## 7. Versioning and Interoperability

- Schemas are versioned under `protocol/v0/` with JSON Schema. Breaking changes require a new version directory (`protocol/v1/`) and a migration note.
- APIs are versioned (`/api/v0/...`) with backwards-compatible additions allowed within `v0` (new optional fields, new endpoints).
- Capabilities are signed and versioned; nodes and coordinators negotiate via `protocol_version`.
- An open **node-to-node protocol** (for future direct dispatch without coordinator) is defined as a set of signed message types, not as a transport — any transport that delivers the messages conforms.

---

## 8. Decision

Adopt these ten protocol objects, the lifecycle state machine, transport separation, and the seven core interfaces as the v0 protocol. Implement them as versioned JSON schemas first, with the Python reference implementation as a conformant implementation — not the definition.

Any change to object schemas, lifecycle transitions, or interface semantics requires an ADR and a protocol version bump if breaking.

---

## 9. Consequences

- **Positive:** Protocol-first design makes the system genuinely federatable and language-portable. Explicit verification policy prevents the "hashes match = correct" fallacy. Least-privilege + local-first makes owner sovereignty enforceable, not aspirational.
- **Negative:** Strict schema versioning and canonical JSON signing add upfront rigor. Pluggable verification and federation interfaces add design cost before they are fully exercised.
- **Neutral:** Choosing HTTP/JSON over gRPC/libp2p in v0 keeps the protocol debuggable at the cost of raw throughput — acceptable for the cooperative-scale demo.

---

## 10. References

- ADR-001: Thesis and Trust Boundaries
- `protocol/v0/` — JSON schemas (to be added)
- `rtc/protocol/` — Python object models (to be added)
