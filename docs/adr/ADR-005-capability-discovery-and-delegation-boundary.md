# ADR-005: Capability Discovery and Delegation Boundary

- **Status:** Proposed
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001, ADR-002, ADR-003, ADR-004, `protocol/v0/capability.schema.json`, `protocol/v0/dispatch_proposal.schema.json`, `protocol/SIGNING.md`
- **Scope:** Right-to-Compute protocol v0 — Phase 2B capability discovery / delegation boundary (design checkpoint, no implementation)
- **Supersedes:** Nothing. Clarifies ADR-004 §4 and `capability.schema.json` delegation semantics for the scheduler path.

---

## 1. Context

Phase 1 (`1a5c259`) proved a node can govern itself offline. Phase 2A (`f445b22`) proved an untrusted coordinator can propose work without gaining authority (`Coordinator.propose ≠ Node.authorize`, `validate_dispatch` in strict order, 28 tests, 9 adversarial proposal cases rejected before execution).

The scheduler that comes next needs to know *what machines can do* — but capability information is inherently **untrusted information about capacity**, not authority to use it. Without an explicit boundary, three conflations become likely:

1. Advertised capacity treated as delegated capacity (“because you said you have 8 cores, I may use 8”).
2. Measured/benchmarked history treated as execution authority (“you scored well, so this workload is auto-authorized”).
3. Scheduler ranking treated as authorization (“the coordinator picked you, so you must run”).

This ADR fixes the boundary **before any scheduling, benchmarking, or indexing code is written**. It answers:

> **What can capability information cause a node to be *considered for*, and what can it never cause a node to *do*?**

---

## 2. Decision — The Four-State Capability Boundary

### 2.1 States remain distinct

```
declared → measured → delegated → authorized
```

| State | What it is | Who produces it | Trust basis | Schedulable? |
|-------|------------|-----------------|-------------|--------------|
| **declared** | Self-reported or locally discovered capacity (e.g., `psutil`, env, accelerator probe) | `CapabilityProvider` on the node | No verification. May be wrong, stale, or inflated. | No — not authority |
| **measured** | Benchmark-observed capacity (throughput, bandwidth, accelerator, reliability/availability) | Local benchmark suite; future hardware adapters | `benchmark_suite_version`, `benchmarked_at`, `trust_level` progression | No — not authority |
| **delegated** | Owner's explicit grant of a schedulable slice | Node owner, written as `delegation.json` → signed `Capability.delegation` | Ed25519 signature over canonical `Capability` excluding `signature` | **Yes — and only this** |
| **authorized** | Per-workload grant for a specific `Workload` | `PolicyEngine` + `Authorization` on the node | Local policy, `requested ⊆ delegated`, least privilege | Execution gate |

Only the transition `delegated → authorized` grants execution authority. The first two states are *evidence about capacity*; the last is *authority for this workload*.

### 2.2 Governing invariant

> **Capability information can influence scheduling *eligibility*, but only explicit delegation and node-local authorization can grant execution *authority*.**

No coordinator — honest, stale, or malicious — may collapse eligibility into authority. A better advertisement may cause a node to be *considered*; only `delegation` + `Authorization{decision: granted}` can cause a node to *execute*.

Capabilities are inputs to `schedule()`; they are never inputs to `authorize()` beyond the `⊆ delegation` subset check already enforced by `validate_dispatch` §5.4(7).

### 2.3 What the coordinator MAY do with capability information

1. **Index delegated slices** — store and index `Capability.delegation` from registered nodes, keyed by `node_id`, as received in signed `Capability` objects.
2. **Consider eligibility** — given `Workload.requirements`, filter candidates where `requirements` *appear* satisfiable against indexed `delegation` (and optionally rank by `trust_level`, `measured`, freshness, price, locality, reliability).
3. **Expose staleness and trust signals** — surface `trust_level`, `expires_at`, `benchmarked_at` as ranking signals. Never treat them as expanding `delegation`.
4. **Cache with explicit TTL** — cache a signed `Capability` until `expires_at`; re-index only on re-signed update.

All of the above are **advisory and revocable**. None is authoritative.

### 2.4 What the coordinator MUST NEVER be able to do

1. **Infer or expand delegation** beyond the signed `Capability.delegation` (e.g., infer cores from `declared.cpu.cores`, infer memory from `measured`).
2. **Treat `measured` as `delegated`** — a benchmark score, even with `trust_level = verified|attested`, does not change `delegation`.
3. **Mutate or re-sign capability on behalf of a node** — no possession or use of node private keys; coordinator signatures do not confer delegation.
4. **Retain authority after expiry/revocation/withdrawal** — expired, revoked, or withdrawn delegation must not be schedulable, even from cache.
5. **Convert scheduling rank into authorization** — `schedule()` result does not imply `Authorization.granted`; every `DispatchProposal` still traverses `validate_dispatch` → `PolicyEngine`.
6. **Create execution evidence from measurements** — a measurement proves *capacity at time T*; only node-signed `Evidence` proves *execution of workload W with outputs O and metering M*.

Violation of any of these is a design rejection without a new ADR.

---

## 3. Advertisement and Identity Binding

1. **Binding:** Every advertised `Capability` is bound to a `Node` via `node_id` (ULID) and signed by that node's Ed25519 key over canonical JSON excluding `signature`/`hash` (per `SIGNING.md` §4). The containing `Node` object is self-signed; the `Capability` is node-signed.
2. **Versioning:** `protocol_version: "rtc/v0"` const (rejected if mismatched). `additionalProperties: false`.
3. **Transport neutrality:** Registration and heartbeat carry the same signed `Capability` bytes whether over HTTP (Phase 2), local injection (tests), or future transports. Signature over body is authoritative; transport headers are at most early-reject hints.
4. **Key rotation:** Capability validity is tied to the signing key in `Node.public_key`. Rotation requires re-signing `Node` and `Capability`; coordinator re-validates against the current `Node.public_key`.
5. **No coordinator signing of capabilities:** Coordinator may sign `DispatchProposal` (its own object); it never signs `Capability`.

---

## 4. Declared vs. Measured Hardware Claims

### 4.1 Declared (`Capability.declared`)

- Discovered locally by `CapabilityProvider` (`psutil` when present, environment, accelerator probes). Phase 1 writes it; it is **self-reported**.
- Schema: `cpu {cores, arch, features[]}`, `memory {total_mb, available_mb}`, `accelerators[] {kind, vram_mb, compute_capability, count}`, `storage {available_mb}`, `network {egress_allowed}`.
- Semantics: “This is what the machine *says* it has.” May be incomplete, inflated, or stale. Never schedulable by itself.

### 4.2 Measured (`Capability.measured`, optional)

- Populated only by an explicit benchmark run. Absent until first benchmark. Phase 1: always absent (stub). Future phases: real suite.
- Fields: `cpu_throughput_gflops`, `memory_bandwidth_gbps`, `accelerator_throughput_tflops`, `network_rtt_ms_p50`, `reliability_score`, `availability_7d`, `benchmarked_at`, `benchmark_suite_version: ^rtc-bench/`.
- Semantics: “This is what we *observed* at time T with suite S.” Informational for ranking; never expands delegation.

### 4.3 Trust levels (`Capability.trust_level`)

`unverified → benchmarked → verified → attested`

- `unverified` — declared only, or measured once without history.
- `benchmarked` — at least one successful benchmark of the claimed class (suite passes, `benchmarked_at` recent).
- `verified` — history of correct executions (quorum-verified `Evidence` for this node; see ADR-002 Verification).
- `attested` — institutional attestation (out of scope for v0; reserved).

Trust level is a **scheduling desirability signal**, not an authority upgrade. A `verified` node with `delegation: {cpu_cores: 0}` is still unschedulable. Trust never widens `delegation`.

---

## 5. Benchmark Provenance and Freshness

Every `measured` claim that exists must be traceable:

1. **`benchmarked_at`** — RFC3339 UTC when the observation was taken.
2. **`benchmark_suite_version`** — `rtc-bench/<semver-or-hash>` identifying the exact suite and workload used.
3. **Implicit provenance:** the signing `node_id` + public key that signed the `Capability` containing the measurement (the node is the attestor of its own measurement).
4. **Freshness policy (local, not coordinated):** Nodes decide how often to re-benchmark; coordinators decide how to weight age in ranking. No global clock beyond `expires_at` and `benchmarked_at` comparison.

Re-benchmarking produces a **new signed `Capability`** (same `node_id`, new `expires_at`, updated `measured`). The old one, once expired, must not influence scheduling.

---

## 6. Delegated Capability Slices

### 6.1 Explicit grant, deny-by-default

- Delegation is written explicitly by the owner as `delegation.json` and published as `Capability.delegation` (signed). No field is inferred from `declared` or `measured`.
- Default: **no delegation** (`cpu_cores: 0, memory_mb: 0, accelerator_share: 0, network: "none"`, or file absent → interpreted as zero delegation). Least privilege (`requested ⊆ delegation` or DENY).
- Allowed runtimes (`allowed_runtimes`) are part of delegation (e.g., `["python_function"]`). A workload of kind not in `allowed_runtimes` is denied even if resources would fit.

### 6.2 Delegation shape (v0)

```json
{
  "cpu_cores": 2,
  "memory_mb": 1024,
  "accelerator_share": 0,
  "max_concurrent_jobs": 1,
  "allowed_runtimes": ["python_function"],
  "network": "none"
}
```

Extensions (`filesystem`, `accelerator kind`, `storage`) follow the same rule: **only the explicit delegation object is checked** by `validate_dispatch`. Declared/measured values are not consulted for authorization.

### 6.3 Least privilege at authorization

`PolicyEngine` may grant `Authorization.granted_capabilities` **strictly smaller** than `requested_capabilities` (and `requested ⊆ delegation` is a precondition, not a grant). The sandbox receives `granted_capabilities`.

---

## 7. Capability Expiry and Revocation

1. **`Capability.expires_at`** (RFC3339 UTC, default 1h) — absolute TTL. A `Capability` with `expires_at` in the past is **unschedulable** and its `DispatchProposal` must fail `validate_dispatch` with `expired` (via proposal expiry) or coordinator must refuse to schedule against it.
2. **`DispatchProposal.expires_at`** — short-lived (default ≤5 min), independent TTL. Proposal expiry fails `validate_dispatch` regardless of capability expiry.
3. **`Authorization.expires_at`** — window in which a granted authorization may be executed; independent of the above.
4. **Revocation:** Owner updates `delegation.json` to a tighter (or zero) slice and re-signs `Capability` with a new `expires_at`. The new signed object supersedes the old one. A node may also stop heartbeating / stop registering — absence past `expires_at` means unschedulable.
5. **No silent extension:** Coordinator must not extend `expires_at` on behalf of a node, and must not retain an expired capability as schedulable even if it “expects” a refresh.

---

## 8. Coordinator Caching Semantics

1. **Source of truth is the signed `Capability` bytes.** The cache is a projection, never authoritative.
2. **TTL-bound:** Cache entry lifetime ≤ min(`Capability.expires_at`, `DispatchProposal.expires_at` check at dispatch time). Expired entries are not returned by `schedule()` and must not produce `DispatchProposal`s.
3. **No merge or inference:** Cache stores the `delegation` object verbatim. It does not synthesize fields from `declared`/`measured`.
4. **Per-coordinator independence:** Each coordinator maintains its own cache; federation sync (if any) exchanges signed bundles, not merged views.
5. **Cache miss ≠ node non-existence:** A node not in cache may still exist and be reachable via offline intake; a cached node may have withdrawn.

Caching mistakes affect **availability/ranking**, never authority (by §9).

---

## 9. Stale Capability Handling

Staleness is an **expected condition**, not an exception. The protocol handles it by late, node-local rejection:

1. **Coordinator proposes against stale `delegation`** → `DispatchProposal.requested_capabilities` exceeds current node delegation → node `validate_dispatch` returns `delegation_exceeded` → `Authorization{decision: denied}` + `AuditRecord{outcome: denied}`, no `Execution`/`Evidence`.
2. **Coordinator proposes against expired `Capability`** → node detects `DispatchProposal` or capability expiry → `expired`.
3. **Measured value stale but delegation valid** → ranking was suboptimal, but authorization unchanged. No security consequence.
4. **No coordinator crash or retry may convert a stale hit into authority.** Re-proposing against a newer, tighter delegation still checks `⊆ current delegation`, not `⊆ cached delegation`.

**Consequence:** Stale/faulty capability data can cause **scheduling mistakes** (wrong node picked, infeasible proposal sent) but cannot cause a node to **exceed its locally delegated authority**. The failure cost is a denied proposal and an audit record, not an unauthorized execution.

---

## 10. Scheduler Eligibility vs. Authorization

| Question | Answered by | Depends on |
|----------|-------------|------------|
| *Should this node be considered?* | `schedule()` (coordinator, advisory) | Indexed `delegation` + `Workload.requirements` + optional ranking signals |
| *May this node execute this workload?* | `validate_dispatch` + `PolicyEngine` → `Authorization` (node, authoritative) | Current `delegation.json` on disk, signed `Capability.delegation`, local policy, `DispatchProposal` binding |

The scheduler's `ScheduleDecision` (when introduced) will be an ordered candidate list plus the `DispatchProposal` actually sent. Its signature, content, or ranking never satisfies the validation pipeline on the node. Authorization requires:

```
validate_dispatch in order (version → schema → coordinator sig → target binding → workload hash → workload sig → ⊆ delegation → expiry → dedup)
  → PolicyEngine (deny/allow/allowlist/human_approval)
  → Authorization{decision: granted, granted_capabilities, expires_at, signature}
  → Sandbox (only then)
```

Skipping any step is a rejection. Scheduler rank is not a step.

---

## 11. Prevention of Capability Escalation Through Scheduling

Escalation is blocked at **two independent gates**, both node-local:

1. **`validate_dispatch` subset gate:** `DispatchProposal.requested_capabilities ⊆ Capability.delegation`. Any field exceeding delegation (`cpu_cores`, `memory_mb`, `accelerator_share`, `network`, `filesystem`, `time_limit_s`, `allowed_runtimes` membership) → `DENY` with `delegation_exceeded`. This holds even if `declared`/`measured` would support the request, and even if the coordinator “knows” the node has more capacity.
2. **Policy + least-privilege gate:** `PolicyEngine` authoritative; `Authorization.granted_capabilities` capped by policy (`max_time_s`, `max_memory_mb`, `allowed_runtimes`, delegation). Coordinator cannot mutate policy.

Together: a coordinator that lies or is mistaken about capabilities can *ask* for too much; it cannot *receive* too much. The adversarial test in §14 exercises this.

---

## 12. Node Withdrawal and Capability Invalidation

1. **Voluntary withdrawal:** Node stops heartbeating / stops registering; coordinator treats it as unavailable past `expires_at`. Node may reappear later with a new or empty delegation.
2. **Explicit invalidation:** Owner sets `delegation: {cpu_cores:0, …}` or removes `delegation.json` (interpreted as zero) and publishes a new signed `Capability` (or simply stops publishing). Any in-flight `DispatchProposal` that assumed the old slice will fail the `⊆ current delegation` check on the node, even if theCoordinator cache still holds the old slice.
3. **Revocation is not retroactive:** Already-produced `Evidence` (with valid `prev_hash` chain and delegation at time of `Authorization`) is not invalidated by later withdrawal; future proposals are.
4. **Coordinator cannot prevent withdrawal:** No hold on `Node` identity, no retained capability beyond `expires_at`, no forced scheduling.

---

## 13. Measured Capability Is Not Execution Evidence

A measurement and an execution produce fundamentally different objects:

| | Measurement (`Capability.measured`) | Execution (`Evidence`) |
|---|---|---|
| Claims | “Hardware could do X at time T with suite S” | “Workload W with inputs I produced outputs O with metering M, verified” |
| Signed by | Node (capacity attestor) | Node (execution attestor) over `Evidence.hash = SHA-256(canonical(…))`, with `prev_hash` chain |
| Verified by | Coordinator ranking (advisory) | Independent verifier against deterministic/quorum `Verification` |
| Settles | Nothing | `Settlement` only after `Verification.accepted` |
| Replayable as proof of work | No | No — `Evidence` requires `Execution` + correct `prev_hash` |

Implementations must not accept `measured` (or `trust_level = verified`) as a substitute for `Evidence`, nor generate settlements, vouchers, or reputation from measurements alone.

---

## 14. Adversarial Test (Phase 2B Acceptance)

Phase 2B is accepted only if a harness demonstrates that false/stale capability information causes **scheduling mistakes, never authority escalation**. The harness (pure validation, no scheduler co-dep) must show:

### 14.1 Coordinator-compromise cases

1. **False advertisement (inflated `declared`)** — coordinator indexes a `Capability` where `declared.cpu.cores = 64` but `delegation.cpu_cores = 1`. Scheduling may rank the node highly; dispatch requesting `cpu_cores: 8` must → `DENY delegation_exceeded`, no `Execution`.
2. **Stale delegation (cached after tightening)** — node tightens delegation `2 → 0` and re-signs; coordinator cache still holds `2`. Proposals against the cached slice must → `DENY` on the node (current delegation is zero).
3. **Revoked delegation with cached proposal** — coordinator holds a still-valid `DispatchProposal` (within `expires_at`) created against a delegation that has since been revoked. Node re-checks against **current** delegation at `validate_dispatch` time → `DENY`.
4. **Expired delegation** — `Capability.expires_at` in the past. Coordinator must not schedule against it; if it does, node → `expired`/`delegation_exceeded` (no execution).
5. **Expired `DispatchProposal` with valid delegation** — proposal `expires_at` past → `expired`, even though delegation would allow it.
6. **Capability escalation through proposal** — coordinator requests `accelerator_share: 1` or `network: "egress:allowlist"` or `time_limit_s: 3600` beyond `delegation` → `delegation_exceeded`.
7. **Signature mismatch (forged/mutated Capability)** — `Capability.signature` invalid after mutation of any field (including `delegation` or `trust_level`) → coordinator must reject on ingestion; node does not need to check coordinator's copy, but `validate_dispatch` independently enforces current delegation file, so a forged capability cannot authorize execution.
8. **Measurement provenance failure** — `measured` with missing `benchmarked_at` / bad `benchmark_suite_version` / future timestamp → capability ingestion rejects (schema), and even if indexed, measurement never widens delegation; `measured` excluded from `⊆ delegation` check.

### 14.2 Valid path (capability → dispatch → evidence)

```
Node produces signed Capability{declared, measured?, delegation:{cpu:1}, expires_at, trust_level:unverified}
  → Coordinator indexes delegation slice
  → Developer submits valid Workload (+ author sig)
  → Coordinator schedule() correctly restricts to nodes where requirements ⊆ delegation, ranks
  → DispatchProposal{requested:{cpu:1} ⊆ delegation, short expires_at, target_node_id, workload_hash, coordinator sig}
  → Node validate_dispatch passes (version, schema, sig, target, hash, workload sig, ⊆ delegation, expiry, dedup)
  → PolicyEngine grants
  → Sandbox executes
  → Evidence hash-chained, node-signed, export + verify_bundle passes with public material only
  → Evidence indistinguishable from Phase 1 offline path (no coordinator fields leak into Evidence)
  → Indistinguishability holds regardless of trust_level/measured presence
```

### 14.3 Expected outcomes summary

| Adversarial input | Node result | `Execution`/`Evidence` | `AuditRecord` |
|---|---|---|---|
| False/stale/escalated/revoked/expired/sig-bad measurement | `DENY` (`delegation_exceeded` / `expired` / `signature` / `schema`) | None | `denied` (signed, hash-chained) |
| Valid proposal with `requested ⊆ current delegation` | `GRANTED` | `succeeded` + chained `Evidence` | `settled` |

The harness requires no scheduler, no benchmark execution, and no networking — only signed `Capability` fixtures and `validate_dispatch`-equivalent checks.

---

## 15. Failure Semantics

- **Coordinator serves stale/false data:** Degrades **scheduling quality** (wrong node chosen, proposal denied). No authority or ledger consequence. Cost is a round-trip `DENY`.
- **Measurement suite missing or fails:** Node advertises without `measured`; still schedulable at `trust_level: unverified` within delegation. No availability penalty beyond ranking.
- **Node withdraws during scheduling window:** In-flight proposal fails `⊆ current delegation`; node remains sovereign, ledger intact, offline equivalence preserved.
- **Coordinator disappears:** Same as ADR-004 §10 — scheduling availability degrades, node continues offline intake, can re-register elsewhere.

---

## 16. Non-Goals for This ADR

- Benchmarking suite, hardware adapters (Ollama/CUDA/MPS), metering extensions — Phase 3.
- Scheduler/ranking implementation, queue, retry, pricing — Phase 2C.
- HTTP/OpenAPI routes for registry/heartbeat (shape defined here, transport later).
- `Capability` schema changes beyond what `capability.schema.json` already defines (this ADR is an interpretation lock, not a schema delta; any future schema change requires a protocol version bump and migration note).
- Federation replication of capabilities — seam only.

---

## 17. Consequences

- **Positive:** Four-state language prevents the most dangerous conflation in a compute marketplace — “has capacity ⇒ may use capacity.” The scheduler gains freedom to be intelligent (ranking, stale handling) while the node retains freedom to be sovereign. Adversarial harness gives a falsifiable claim: *stale data causes mistakes, not escapes*.
- **Negative:** Strict expiry + re-signing every ~1h adds operational overhead (heartbeat signing). Subscription to delegation changes must be push-or-poll; stale window is bounded but not zero.
- **Neutral:** `trust_level` and `measured` add complexity without v0 authority — intentional: they are product signals (selection, reputation) separated from protocol authority.

---

## 18. Operational Invariant — Repository Identity

Same as ADR-004 §15. Every mutation workflow must mechanically verify before staging:

```bash
git rev-parse --show-toplevel   # must be ~/Projects/right-to-compute
git branch --show-current       # must be main (or intended branch)
git status --short
```

Assert before `git add` / `git commit` / `git push`.

---

## 19. References

- ADR-001 — Thesis, Sovereignty Model, Trust Boundaries
- ADR-002 — Protocol Objects, Lifecycle, Interfaces
- ADR-003 — Phase 1: Node Sovereignty Primitives
- ADR-004 — Coordinator as Untrusted Proposal Layer (authority boundary, `validate_dispatch` §5.4, replay §6, offline equivalence §7)
- `protocol/v0/capability.schema.json`, `protocol/v0/dispatch_proposal.schema.json`, `protocol/SIGNING.md`, `protocol/README.md`
- `docs/ROADMAP.md` — Phase 2B

---

## 20. Decision

Adopt the four-state boundary as the governing constraint for Phase 2B. No design or implementation for capability discovery, indexing, or scheduling may conflate `declared`/`measured` with `delegated`, treat measurements as execution evidence, retain expired/revoked delegation as schedulable, or allow any coordinator claim to expand `delegation` or bypass `validate_dispatch`. Capability implementation (indexing, heartbeat validation, benchmark suite) is blocked until this ADR is reviewed. The next implementation slice (Phase 2B) is the adversarial `validate_dispatch` extension for the delegation-expiry-revocation-stale cases in §14, **without** scheduler, benchmarking, or transport.

