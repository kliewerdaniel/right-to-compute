# ADR-001: Thesis, Sovereignty Model, Trust Boundaries, and Non-Goals

- **Status:** Proposed
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Scope:** Right-to-Compute protocol v0

---

## 1. Context

Hyperscale cloud providers have become de facto gatekeepers of computational capacity. Individuals, universities, libraries, cooperatives, and small businesses own significant idle CPU/GPU/VRAM that cannot be contributed to or consumed from an open network without surrendering ownership, control, or portability to a single provider.

Right-to-Compute is infrastructure software that implements the technical foundation of a **Right-to-Compute distributed infrastructure network**: a federated marketplace and execution protocol where participants contribute idle capacity while retaining ownership and control of their hardware, and authorized workloads consume that capacity without depending on a single hyperscale provider.

This ADR establishes the thesis, the sovereignty model, the trust boundaries, and the explicit non-goals that constrain all subsequent protocol and implementation decisions.

---

## 2. Thesis

> A person should be able to own a machine, contribute its idle computational capacity to an open network, receive verifiable compensation for that contribution, and use the resulting network to access computational capacity themselves — without needing permission from a hyperscale cloud provider.

The fundamental abstraction is **verifiable computational capacity**, not tokens, not speculation, not a marketplace listing.

---

## 3. Architectural Principle

> **The coordinator can propose computation; the node decides whether computation is authorized; the workload produces evidence; independent verification determines whether that evidence is acceptable; and settlement follows verified work.**

This yields a clean separation:

```
Ownership → Authority → Execution → Verification → Compensation
```

No single role holds more than one of these powers over a participant's machine without that participant's explicit, revocable delegation.

---

## 4. Sovereignty Model

### 4.1 Owner Sovereignty

- Every node is owned by a participant who retains **physical and logical control** of the hardware at all times.
- A node may **join, contribute capacity, earn credits, consume capacity, export its identity and records, and leave** without surrendering hardware, credentials, or becoming dependent on a single coordinator.
- No coordinator can **silently execute workloads on a node, alter execution evidence, confiscate earned credits, or prevent a node from leaving**.
- A node remains capable of **enforcing its security policy and recording evidence while disconnected**, synchronizing later when connectivity returns (local-first).

### 4.2 Capabilities Are Delegated, Not Seized

- A node discovers its hardware capabilities locally and **exposes only explicitly delegated resources** (CPU cores, GPU/VRAM slices, memory, network, filesystem, device access).
- Delegation is **scoped, time-bounded, and revocable**. The node advertises a `Capability` — the coordinator never probes the machine directly.
- Resource discovery includes a **benchmarking system that measures actual throughput, VRAM, memory bandwidth, compute capability, network latency, reliability, and availability** rather than trusting self-reported specs alone. Measured capabilities are signed separately from declared ones.

### 4.3 Data Centers Are Participants, Not Gatekeepers

A hyperscale provider, a university cluster, and a consumer workstation join the **same network as peers** under the same protocol. No participant receives privileged protocol authority by virtue of scale. Scale may affect scheduling desirability (price, reliability, throughput) but never protocol authority.

### 4.4 Federation From Day One (As Interface, Not Dependency)

The reference implementation includes a single coordinator for simplicity, but the protocol defines clean interfaces for **federated coordinators, cooperative schedulers, peer discovery, multiple marketplaces, and eventually decentralized scheduling**. Federation is an architectural capability — v0 does not force a P2P stack (no mandatory libp2p/DHT) before the core compute protocol is demonstrated.

---

## 5. Trust Boundaries

### 5.1 Mutually Distrustful Roles

```
Workload Author  ≠  Worker Node  ≠  Coordinator  ≠  Verifier  ≠  Settlement
```

- The **workload** may be adversarial (malicious code, resource exhaustion, exfiltration attempts).
- The **worker node** may be adversarial (false execution claims, result poisoning, metering fraud).
- The **coordinator** may be adversarial (biased scheduling, censorship, collusion).
- The **verifier** may be adversarial (false attestations).
- Assume any remote claim may be adversarial; **signatures establish identity and provenance, verification establishes correctness**.

### 5.2 Explicit Security Boundaries

| Boundary | Enforced By | Guarantee |
|---|---|---|
| Workload → Host | Sandbox + capability policy | Workload cannot access host credentials, private files, or un-delegated devices |
| Coordinator → Node | Authorization gate | Coordinator cannot execute on node without node's independent authorization |
| Node → Evidence | Hash-chained, signed ledger | Node cannot silently alter historical evidence; third parties can reconstruct provenance |
| Workload → Network | Policy (deny by default) | Workload has no network unless explicitly granted |
| Any → Settlement | Verification gate | Settlement follows *verified* work only; unverified evidence does not settle |

### 5.3 What the System Can Guarantee

- **Provenance:** which node executed what artifact with what inputs and produced what outputs, under what authorization, with what verification.
- **Isolation:** workloads run inside strongly isolated sandboxes with minimum authority (filesystem, network, process, device, memory, runtime).
- **Tamper-evidence:** append-only, hash-chained, signed evidence ledger; third parties can independently verify the chain.
- **Owner control:** owner-defined policies and approval modes (`deny` / `allow` / `allowlist` / `human_approval`) are authoritative on the node.

### 5.4 What the System Cannot Guarantee

- **Correctness of arbitrary computation** without an appropriate verification strategy. Matching hashes ≠ universal proof. Verification is workload-specific and must be explicitly represented.
- **Confidentiality of inputs/outputs against a compromised host.** The host operator can observe what runs on their hardware. Confidential compute (TEEs) is a future extension, not a v0 guarantee.
- **Liveness under adversarial network partitions.** The system is local-first and recovers, but cannot guarantee scheduling progress when no suitable workers are reachable.
- **Prevention of all Sybil attacks at the protocol layer.** Mitigated via trust levels, benchmarking, staking-reputation (non-speculative), and verification — but not eliminated by signatures alone.

---

## 6. Threat Model

The system is designed to withstand:

| Threat | Mitigation |
|---|---|
| **Malicious workload authors** | Capability-based sandboxing, deny-by-default policies, resource limits, no arbitrary remote commands |
| **Compromised / malicious workers** | Redundant execution, deterministic verification, test-vectors, quorum policies, benchmarking vs. declared caps, metering audits |
| **Malicious coordinators** | Node-side authorization gate, no coordinator-held node keys, evidence signed by node, federation prevents single-coordinator lock-in |
| **Colluding workers** | Independent verifier selection, diverse hardware quorum, challenge-response (extension) |
| **Sybil nodes** | Benchmarked capabilities, trust levels, reliability history, voucher/pool governance |
| **Replay attacks** | Nonces, workload IDs, evidence chain hashes, time bounds |
| **Credential theft** | Ed25519 node identities, no host credentials exposed to workloads, no coordinator-held private keys |
| **Resource exhaustion** | CPU/mem/time limits, sandbox cgroups, scheduler admission control |
| **Data exfiltration** | No network by default, explicit egress policies, filesystem scoping |
| **Model theft** | Input/output hashing, sandboxed model loading, no host file exposure |
| **Result poisoning** | Redundant execution with comparison, verification strategies, quorum |
| **DoS / scheduling manipulation** | Rate limiting, trust-weighted scheduling, stale-capability expiry, duplicate-execution deduplication |
| **Fraudulent metering / reporting** | Benchmarked baselines, independent metering, verification-gated settlement |

**Adversarial test question (first-class):**

> *Can a hostile participant make the network believe computation happened when it did not, obtain compensation without providing the claimed resources, execute outside its authorized capabilities, poison another participant's workload, or manipulate another participant's machine?*

Property-based and integration tests must be written specifically to attempt these.

---

## 7. Non-Goals and Hard Exclusions (v0)

Explicitly out of scope for the reference implementation:

1. **No blockchain, no token, no speculation.** Compute credits are an accounting abstraction (verified work / authorized purchasing capacity), not a cryptocurrency.
2. **No mandatory libp2p / DHT / P2P stack.** Federation is an interface; transport is HTTP/JSON in v0.
3. **No Kubernetes as a required runtime.** Docker/Podman are optional adapters; the core has no K8s dependency.
4. **No centralized payment processor.** No Stripe in the core. A future fiat settlement adapter consumes the same verified accounting events.
5. **No distributed training in MVP.** CPU functions + GPU inference first; batch inference before training.
6. **No shared-VRAM illusion.** The protocol explicitly distinguishes *parallelizable jobs* (batch partitioning, independent replicas, expert routing) from *tightly coupled shared-memory jobs*. Consumer GPUs cannot transparently behave as one VRAM pool; the scheduler must reject jobs whose communication requirements exceed available network characteristics.
7. **No coordinator-held private keys or coordinator authority to execute on nodes.**
8. **No proprietary cloud dependency.** No single provider is privileged in the protocol.
9. **No assumption that heterogeneous machines form one coherent accelerator.** Hardware-specific execution is abstracted behind adapters (CUDA / ROCm / Metal/MPS / CPU) so the same workload spec can run where appropriate — but not everywhere simultaneously as one device.

---

## 8. Interfaces Over Implementations

The protocol objects themselves are the product. `Node`, `Capability`, `Workload`, `Authorization`, `Execution`, `Evidence`, `Verification`, `Settlement`, `Voucher`, and `AuditRecord` are **protocol-level objects with versioned schemas** (`protocol/v0/`). The Python reference implementation is the first implementation of those objects, not the definition of them. This is what allows a future Rust node to be a fully interoperable peer rather than a rewrite of Python internals.

Transport, framework, and runtime choices (HTTP, FastAPI, Docker, Ollama, CUDA) are **adapters above the protocol**. The core is dependency-light and portable by design.

---

## 9. Decision

Adopt this thesis, sovereignty model, trust boundaries, threat model, and exclusion list as the governing constraints for all subsequent ADRs and implementation. Any proposal that violates owner sovereignty, conflates identity with correctness, or introduces a privileged coordinator authority must be rejected or explicitly ratified via a new ADR.

---

## 10. Consequences

- **Positive:** Clear separation of powers enables institutional adoption (universities, libraries, cooperatives) without fear of lock-in. Local-first + signed evidence makes the system auditable and recoverable. Dependency-light core keeps the protocol portable.
- **Negative:** Strong isolation and verification add overhead (scheduling, transfer, verification cost) that must be benchmarked explicitly. Federation interfaces add upfront design cost before they are exercised.
- **Neutral:** Choosing not to build on blockchain/K8s/libp2p in v0 means those integrations, if desired later, must be built as adapters against the stable protocol — which is intentional.

---

## 11. References

- ADR-002: Protocol Objects and Lifecycle
- `protocol/v0/` — versioned schemas
- `docs/threat-model.md` (to be expanded from §6)
