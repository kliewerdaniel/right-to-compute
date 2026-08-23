# ADR-004: Coordinator as Untrusted Proposal Layer

- **Status:** Proposed
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001, ADR-002, ADR-003, `protocol/v0/*.schema.json`, `protocol/SIGNING.md`
- **Scope:** Right-to-Compute protocol v0 — Phase 2 authority boundary (design checkpoint, no implementation)
- **Supersedes:** Nothing. Clarifies ADR-001 §5 / ADR-002 §5.1–5.2 for the coordinator role.

---

## 1. Context

Phase 1 (`1a5c259`) proved the sovereignty loop can execute **without any coordinator**:

> `NodeIdentity → Capability.delegation → Workload intake → Policy → Authorization → Sandbox → Execution → Evidence (signed, hash-chained) → Export → Verify (public material only)`

That loop is the architectural center. Phase 2 introduces a coordinator, but must not move the center. The failure mode to avoid is:

> "Add a scheduler, accidentally make it the authority."

This ADR fixes the authority boundary **before any networking code is written**. It answers a single question:

> **What can a coordinator cause a node to consider, and what can it never cause a node to do?**

Coordinator compromise is an **expected operating condition**, not an exceptional threat. The system is secure not because the coordinator is trustworthy, but because coordinator trust is not required for the critical authority transition (`Coordinator.propose ≠ Node.authorize`).

---

## 2. Decision — Authority Boundary

### 2.1 Governing invariant

```
Coordinator proposes. Node authorizes. Evidence proves. Verification decides. Settlement follows.
```

No coordinator — single, federated, or malicious — may collapse `propose` into `authorize`, `execute`, or `evidence`.

### 2.2 What the coordinator MAY do

The coordinator is an **untrusted proposal and routing layer**. Its legitimate authority is limited to:

1. **Discovery** — enumerate registered nodes and their advertised capabilities.
2. **Capability indexing** — store and index the *advertised* `Capability` objects nodes choose to publish (see §4). No probing of nodes.
3. **Scheduling proposals** — given a `Workload`, produce a ranked set of *candidate* nodes that appear to satisfy `Workload.requirements` against advertised capabilities.
4. **Dispatch-as-proposal** — transmit a `DispatchProposal` (see §5) to a specific node, binding a workload to that node for consideration.
5. **Workload routing** — forward artifacts/inputs that are content-addressed (hash-identified) where the node has consented to receive them.
6. **Settlement proposals** — propose `Settlement` allocations *downstream* of verified `Evidence` (see §10). No settlement without verification.

All of the above are **proposals**. None is authoritative until the node independently validates and authorizes.

### 2.3 What the coordinator MUST NEVER be able to do

The following are **hard exclusions**. Any design or implementation that enables them is rejected without a new ADR:

1. **Possess or use a node's private key**, or sign as a node.
2. **Mutate a node's local policy** (`deny / allow / allowlist / human_approval`, allowlist contents, delegation bounds).
3. **Escalate capabilities** — grant itself or any workload more `cpu_cores`, `memory_mb`, `accelerator_share`, `network`, `filesystem`, or `time_limit_s` than the node's `Capability.delegation` explicitly allows.
4. **Execute directly on a node** — there is no `Coordinator.execute`. Only the node's `Sandbox` executes, gated by `Authorization{decision: granted}`.
5. **Mutate evidence or the ledger** — no `UPDATE`/`DELETE` on `evidence.jsonl`/`audit.jsonl`, no rewriting of `prev_hash`/`hash`/`signature`.
6. **Rewrite settlement outside the verification gate** — no settlement for unverified or rejected evidence.
7. **Prevent node withdrawal** — a node may stop heartbeating, expire its capability, and leave; coordinator cannot retain or exercise its identity.

If a coordinator could do any of these, Phase 1's sovereignty proof would be invalidated.

### 2.4 Node authority (unchanged from Phase 1)

The node retains exclusive authority over:

- **Identity** — key generation, storage (`0600`), rotation, and `node.json` signing.
- **Capability delegation** — what slice of `declared`/`measured` is schedulable (`Capability.delegation`).
- **Policy evaluation** — `PolicyEngine` is local and authoritative; `allow` vs `allowlist` vs `human_approval` is decided on the node.
- **Authorization** — producing `Authorization{decision, granted_capabilities, expires_at, signature}`. This is the sole gate to `Execution`.
- **Execution** — `Sandbox.prepare/execute/destroy` with least privilege (`granted_capabilities`).
- **Evidence creation** — signing `Evidence.hash` and appending to the hash chain.
- **Acceptance/rejection** — final `denied` vs `granted` vs `human_approval_required` is the node's word, not the coordinator's.

Removing the coordinator must not invalidate any of the above — **offline equivalence** (§7).

---

## 3. Proposal Binding

Every coordinator proposal that a node is asked to consider **must** be a signed, versioned, bound object. A proposal that is not bound is rejected before policy evaluation.

### 3.1 Required bindings

A `DispatchProposal` (and any `ScheduleProposal` that precedes it) must bind:

- `protocol_version` — `rtc/v0` (reject unknown versions per `SIGNING.md` §8).
- `id` — ULID, unique per proposal (replay identifier / nonce).
- `workload_hash` — `sha256:<hex>` (or `blake3:<hex>`) of the canonical `Workload` bytes. The workload is content-addressed; the proposal does not redefine it.
- `workload_id` — ULID of the `Workload`.
- `target_node_id` — ULID of the intended `Node`. A proposal bound to node A must be rejected by node B.
- `requested_capabilities` — the exact subset of `Capability.delegation` the coordinator asks the node to grant (cores, memory, accelerator share, network, filesystem, time limit). Must be `⊆ delegation` to be grantable.
- `expires_at` — RFC3339 UTC. Proposals are short-lived (default ≤5 minutes).
- `coordinator_id` — identity of the proposing coordinator (public key / `coordinator_id`). Proposals are signed by the coordinator.
- `nonce` — included via `id` (ULID) uniqueness; additional random bytes may be included but `id` is the canonical replay key.

### 3.2 Signing

- Proposals are signed by the coordinator's Ed25519 key over canonical JSON (per `SIGNING.md` §4, same rules as other objects, `signature`/`hash` excluded).
- Nodes verify `signature` against the coordinator's advertised public key **before** any other validation. Invalid signature → reject, no `Authorization` produced.
- Transport headers (`X-RTC-Signature`, `X-RTC-Public-Key`) may duplicate the body signature for early rejection, but body signature is authoritative.

### 3.3 Transport neutrality

Binding is a protocol property, not a transport property. Whether dispatch arrives over HTTP/JSON (Phase 2), gRPC (future), or is injected locally for testing, the same bindings and signature checks apply.

---

## 4. Capability Advertisement Semantics

### 4.1 Three slices remain distinct

Per ADR-002 §2.3 and ADR-003 D8:

- `Capability.declared` — self-reported or locally discovered.
- `Capability.measured` — benchmarked (stub in Phase 1, real suite later).
- `Capability.delegation` — **owner's explicit grant**. Only this slice is schedulable.

The coordinator **discovers and indexes**; it does not measure or grant.

### 4.2 Advertisement is voluntary and scoped

- A node publishes a `Capability` by registering with a coordinator (see §5.1). It may publish to zero, one, or multiple coordinators (federation).
- The coordinator must not infer delegation beyond what the signed `Capability` advertises, and must not retain or advertise a capability after `expires_at`.
- `trust_level` (`unverified → benchmarked → verified → attested`) is informational for scheduling desirability; it never expands `delegation`.

### 4.3 Correctness distinction

```
advertised capability  ≠  delegated capability  ≠  authorization
   (what node says        (what owner allows     (what node grants
    it has)                to be scheduled)       for this workload)
```

- Coordinator may **request** `requested_capabilities ⊆ delegation`.
- Node alone decides `Authorization.granted_capabilities` (least privilege, may be strictly smaller than requested).
- A proposal requesting more than `delegation` must be denied (`Authorization{decision: denied, policy_matched: "delegation_exceeded"}`).

### 4.4 Expiry and freshness

- `Capability.expires_at` (default 1h) bounds staleness. Scheduler must not dispatch to expired capabilities.
- `Authorization.expires_at` bounds the window in which a granted authorization may be executed.
- `DispatchProposal.expires_at` bounds the window in which the proposal may be considered.

---

## 5. Registration, Heartbeat, and Dispatch Protocol (design, not implementation)

This section defines the **protocol shape** Phase 2 will implement. No HTTP routes, serialization changes, or networking code are introduced by this ADR — only the semantics that any transport must satisfy.

### 5.1 Registration

- **Intent:** Node announces presence to a coordinator.
- **Payload:** `Node` (self-signed) + `Capability` (node-signed, with `delegation` and `expires_at`).
- **Coordinator behavior:** Verify both signatures, validate against `protocol/v0/*.schema.json`, store indexed by `node_id`, record `expires_at`. Reject on invalid signature, unknown `protocol_version`, or expired capability.
- **Node behavior:** Registration is voluntary and revocable. Node may re-register with updated `Capability` (e.g., tighter delegation) at any time.

### 5.2 Heartbeat

- **Intent:** Liveness + capability freshness.
- **Payload:** `Capability` (re-signed, updated `expires_at` and optionally `measured`).
- **Semantics:** Absence of heartbeat past `expires_at` → coordinator must treat node as unavailable for scheduling. No penalty beyond descheduling; node may return later.

### 5.3 Scheduling proposal (internal to coordinator, then exposed as dispatch)

- **Input:** `Workload` (author-signed, content-addressed).
- **Coordinator logic:** Match `Workload.requirements` against indexed `Capability.delegation` (availability, locality, price, performance, reliability, trust). Rank candidates. Produce a `DispatchProposal` per candidate (or a ranked list, but dispatch is per-node).
- **No authority:** Ranking is advisory. Coordinator does not decide authorization.

### 5.4 Dispatch-as-proposal

- **Payload:** `DispatchProposal` + `Workload` (and content-addressed artifact/inputs by hash).
- **Node validation (must all pass before policy evaluation):**
  1. `protocol_version == "rtc/v0"`.
  2. `DispatchProposal` signature valid against `coordinator_id`.
  3. `target_node_id == self.id` (reject proposals bound to another node).
  4. `workload_hash` recomputes to `Workload` bytes; `Workload` validates against `workload.schema.json` and author signature.
  5. `requested_capabilities ⊆ Capability.delegation` (otherwise deny without execution).
  6. Not expired (`expires_at` in future), not replayed (see §6), not already consumed.
- **Then:** `PolicyEngine` evaluates (`deny / allow / allowlist / human_approval`). Only `granted` proceeds to `Sandbox`.

Failure at any step produces `Authorization{decision: denied}` (or `human_approval_required`) and an `AuditRecord{outcome: denied}`, both signed and hash-chained. No `Execution` or `Evidence` for denied proposals.

---

## 6. Replay Protection

A node must reject any proposal that is stale, duplicated, expired, or already consumed. This is enforced locally, without coordinator cooperation.

### 6.1 Rules

1. **ULID uniqueness:** `DispatchProposal.id` must be unique per node. A second proposal with the same `id` but differing content is rejected; identical retransmission within the validity window is idempotent (same `Authorization` returned, no new `Evidence`).
2. **Expiry:** `DispatchProposal.expires_at` in the past → reject.
3. **Workload dedup:** `Workload.id` that has already produced `Evidence` for the same `DispatchProposal.id` → reject (no double execution for the same proposal).
4. **Authorization expiry:** `Authorization.expires_at` in the past → `Execution` must not start.
5. **Chain continuity:** `Evidence.prev_hash` prevents reordering of the node's own chain; replayed evidence with wrong `prev_hash` fails `verify_chain`.

### 6.2 No coordinator-held nonce store required

Replay protection is per-node, per-`DispatchProposal.id`, bounded by the proposal and authorization expiry windows. Nodes need not retain unbounded history — only the window of valid proposals and recent authorizations.

---

## 7. Offline Equivalence

Removing the coordinator must not invalidate the node's ability to authorize, execute, evidence, and verify.

- **Invariants preserved without coordinator:**
  - `NodeIdentity` (keygen, `node.json`) works offline.
  - `CapabilityProvider` and `PolicyEngine` are local.
  - `WorkloadRunner.submit → authorize → execute → evidence → export → verify` (Phase 1) continues to work.
  - Evidence produced via coordinator dispatch and evidence produced via offline intake are **indistinguishable** after `Authorization` — same `Evidence` schema, same `hash`/`signature` rules, same chain, same `verify_bundle` with public material only.
- **Coordinator as additive:** The coordinator adds *proposers* of workloads, not a new execution path. `WorkloadRunner` gains a `dispatch_proposal` intake alongside `workload.json` intake; both converge to the same `authorize` gate.

---

## 8. Malicious Coordinator Test (Phase 2 acceptance)

Phase 2 is accepted only if a deliberately compromised coordinator **cannot** bypass the Phase 1 boundary. The test harness must include an adversarial coordinator that attempts:

- Proposing a workload with a **bad artifact hash** (content mismatch).
- Dispatching to the **wrong node** (`target_node_id` mismatch).
- Requesting **capabilities beyond delegation** (escalation).
- Sending **expired** or **replayed** proposals.
- **Lying about scheduling** (claiming a node is suitable when it is not).
- **Disappearing** mid-protocol (no response after dispatch).
- **Replaying** a previously granted proposal to induce double execution.

**Expected results:**

```
Developer → Coordinator (malicious) → DispatchProposal (incorrect) → Node → Policy → DENY
  produces Authorization{decision: denied} + AuditRecord{outcome: denied}, no Execution, no Evidence
```

```
Developer → Coordinator → DispatchProposal (valid) → Node → Policy → GRANTED → EXECUTE → EVIDENCE
  produces Evidence indistinguishable from offline path; verify_bundle passes with public material only
```

The adversarial coordinator test is a **first-class acceptance criterion**, not an optional hardening follow-up.

---

## 9. Federation Seam (interface, not implementation)

Phase 2 defines the seam; it does not implement peer-to-peer federation.

### 9.1 `Coordinator` trait (authoritative)

```python
class Coordinator(Protocol):
    def register_node(self, node: Node, capability: Capability) -> None: ...
    def heartbeat(self, node_id: str, capability: Capability) -> None: ...
    def submit_workload(self, workload: Workload) -> str: ...  # returns workload_id
    def schedule(self, workload: Workload) -> ScheduleDecision: ...  # rank candidates
    def dispatch(self, workload: Workload, node_id: str) -> DispatchProposal: ...
    # Never: execute_on_node, hold_private_key, mutate_policy, alter_evidence
```

`ScheduleDecision` and `DispatchProposal` are protocol objects with the bindings in §3 (versioned schemas in `protocol/v0/` when introduced).

### 9.2 `Federation` trait (abstraction)

```python
class Federation(Protocol):
    def discover_coordinators(self) -> list[CoordinatorInfo]: ...
    def announce(self, coordinator: CoordinatorInfo) -> None: ...
    def sync_registry(self, since: datetime) -> list[Node]: ...  # eventual consistency
```

- Single reference coordinator in Phase 2 (`rtc/coordinator`); `Federation` is the seam for multiple coordinators later.
- No libp2p/DHT in v0 (per ADR-001). Federation sync is at most HTTP pull of signed `Node`/`Capability` bundles.

### 9.3 Federation invariants

- No shared private keys between coordinators.
- Each `DispatchProposal` is signed by its proposing coordinator; nodes verify per-coordinator.
- A node may be registered with multiple coordinators; each registration is independent.

---

## 10. Failure Semantics

- **Coordinator disappearance:** Degrades **scheduling availability**, not node sovereignty or evidence integrity. Nodes retain their ledger, can continue offline intake, and can re-register with another coordinator. No evidence is lost.
- **Network partition:** Node continues to enforce policy and record evidence locally; sync is eventual.
- **Coordinator equivocation** (different proposals to different nodes for same workload): Harmless — each node validates independently; redundant execution (if any) is governed by `Workload.verification` quorum, not by coordinator claims.

---

## 11. Evidence Provenance

- Coordinator proposals **may be recorded as inputs to evidence** (e.g., `Evidence` links `workload_id` and, when dispatched, the `dispatch_proposal_id`), but they are **never authoritative evidence about execution**.
- Only `Evidence` signed by the executing node over `Evidence.hash` (per `SIGNING.md` §4.2) is authoritative about what ran, with what inputs, producing what outputs and metering.
- A coordinator cannot retroactively alter provenance — `prev_hash` chaining and node signatures prevent it.

---

## 12. Settlement

- Coordinator may **propose** `Settlement` allocations, but settlement remains **downstream** of node `Evidence` and independent `Verification`.
- No `Settlement` for unverified or rejected evidence (per ADR-001 §5.2, ADR-002 §2.9).
- Settlement verification requires `Verification.result == accepted`; otherwise `Settlement` is rejected regardless of coordinator signature.

---

## 13. Non-Goals for This ADR

- HTTP routes, OpenAPI spec, header handling, gRPC, libp2p/DHT.
- Docker/Podman sandbox (remains `subprocess` until Phase 3).
- Benchmarking suite, Ollama/CUDA/MPS adapters, marketplace/vouchers.
- Full federation implementation — only the trait seam.
- New protocol schemas — Phase 2 implementation ADR will introduce `dispatch_proposal.schema.json` (and `schedule_decision` if needed) with `additionalProperties: false` and `protocol_version` const.

---

## 14. Consequences

- **Positive:** Authority boundary is explicit and testable before networking exists. Malicious-coordinator test gives a strong security story: compromise is expected, sovereignty survives it. Offline equivalence guarantees the coordinator is additive, not central.
- **Negative:** Strict proposal binding and replay checks add per-dispatch validation cost (signature + hash + expiry + dedup). Worth it for the guarantee.
- **Neutral:** Coordinator remains untrusted, so scheduling quality (price, locality, trust weighting) is best-effort. Correctness does not depend on it.

---

## 15. Operational Invariant — Repository Identity (process lesson)

The Phase 1 implementation surfaced a cwd drift (`rathnone` vs `right-to-compute`) that, if uncaught, would have committed Phase 1 artifacts to the wrong repository. The defect was caught because staging was verified before commit.

**From Phase 2 onward, every mutation workflow must mechanically verify repository identity before staging or committing.** Concretely, before `git add` / `git commit` / `git push`:

```bash
git rev-parse --show-toplevel
git branch --show-current
git status --short
```

and the workflow must assert `toplevel == ~/Projects/right-to-compute` (or the intended repo) and `branch == main` (or the intended branch). This check is a precondition, not a retrospective fix.

---

## 16. References

- ADR-001 — Thesis, Sovereignty Model, Trust Boundaries
- ADR-002 — Protocol Objects, Lifecycle, Interfaces
- ADR-003 — Phase 1: Node Sovereignty Primitives
- `protocol/v0/*.schema.json`, `protocol/SIGNING.md`, `protocol/README.md`
- `docs/ROADMAP.md` — Phase 2

---

## 17. Decision

Adopt this authority boundary as the governing constraint for Phase 2. No coordinator implementation may violate §2.3, weaken proposal binding (§3), conflate advertised/delegated/authorized capabilities (§4), bypass replay protection (§6), or break offline equivalence (§7). Phase 2 implementation is blocked until this ADR is reviewed.

