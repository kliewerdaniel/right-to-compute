# ADR-003: Phase 1 — Node Sovereignty Primitives

- **Status:** Proposed
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001, ADR-002, `protocol/v0/*.schema.json`, `protocol/SIGNING.md`
- **Scope:** Right-to-Compute protocol v0 — first executable milestone (no coordinator, no network)

---

## 1. Context

ADR-001 established *why* the node must be sovereign. ADR-002 defined *what* the ten protocol objects are and *how* they flow through `Ownership → Authority → Execution → Verification → Compensation`. The schemas and `SIGNING.md` (`be502a3`) established the **standard** — canonical JSON, SHA-256/Blake3, Ed25519, hash-chained evidence — as a language-agnostic contract.

Phase 1 must now prove that the standard is **executable without a coordinator**. Concretely, a single disconnected machine must be able to:

> Establish a persistent identity → describe its capabilities → receive a workload → decide authorization locally → execute it → produce a signed, hash-chained evidence record → append it durably → export a bundle that any third party can verify using only public material.

If that loop works offline, the coordinator can later be added as an **untrusted proposal mechanism** (`Coordinator.propose ≠ Node.authorize`) without accidentally becoming the architectural center. If it doesn't, no scheduler, marketplace, or UI built on top will be sovereign.

This ADR ratifies the narrow Phase 1 boundary — what is in, what is explicitly out, and the invariants that make the loop portable and auditable.

---

## 2. Goals / Non-Goals

### 2.1 Goals

- Make the sovereignty model **exist in code**, not just in documentation.
- Provide the **foundational primitives** every later phase depends on: canonical serialization, hashing, Ed25519, schema validation, ledger, identity, capability, policy.
- Achieve a **reproducible offline loop** that can be demonstrated, tested, and exported without network, coordinator, or database.
- Preserve the **protocol-as-product** boundary: primitives in `rtc/protocol` have zero framework deps; everything else is an adapter above.

### 2.2 Non-Goals (explicitly deferred)

- Scheduler, registry, `Coordinator`/`Federation` interfaces, dispatch, heartbeat.
- HTTP API / OpenAPI, `X-RTC-*` header handling, gRPC.
- Docker/Podman sandbox isolation — Phase 1 uses a `subprocess` adapter explicitly marked trusted/dev only.
- Hardware benchmarking / Ollama / CUDA / MPS adapters — Phase 1 stubs measured capabilities.
- Marketplace, vouchers, settlement, cooperative pools.
- UI.

Any Phase 1 proposal that introduces these is out of scope and must be rejected or moved to a later ADR.

---

## 3. Decisions

### D1 — Ledger authority: JSONL authoritative, SQLite rebuildable

- **Decision:** The per-node evidence ledger has a single source of truth: the **append-only, hash-chained `evidence.jsonl`** (one JSON object per line, ordered, `prev_hash` linked per `SIGNING.md` §5). `SQLite + WAL` is a **rebuildable projection/index** for queries only. On startup, `verify_chain()` replays JSONL; on crash, SQLite is rebuilt from JSONL. No `UPDATE`/`DELETE` on JSONL; no divergent truth between stores.
- **Alternatives:** (a) SQLite as source of truth with JSONL as export — rejected: harder to reason about crash consistency, weaker portability. (b) Dual-writer with reconciliation — rejected: unnecessary complexity, violates single-truth invariant.
- **Consequences:** Crash recovery is trivial (replay). Export is the truth (no translation). Third-party verification does not need SQLite.
- **Status:** Accepted

### D2 — Workload intake: file + programmatic, content-addressed, no network

- **Decision:** Two intake paths, both offline:
  1. **User-facing:** `rtc workload submit ./workload.json` — canonical CLI entry. The file's bytes are **copied/content-addressed** into the node's local state (artifact hash + inputs), not referenced by original path. The workload remains reproducible after the original file disappears.
  2. **Programmatic:** `node.submit(workload)` Python API — same semantics, used by tests and embedded callers.
  - No HTTP, no coordinator proposal, no network fetch in Phase 1. `Workload` validation (schema + signature + `protocol_version`) happens at intake.
- **Alternatives:** Network intake — rejected for Phase 1 by definition of "offline." Path-reference without copy — rejected: breaks reproducibility and violates content-addressing.
- **Consequences:** Tests and demos can run fully disconnected. Intake is the seam where the future coordinator will plug in as just another proposer; no rework needed.
- **Status:** Accepted

### D3 — Execution: real Python workload via `Sandbox` trait, `subprocess` trusted/dev only

- **Decision:** Phase 1 **actually executes** a real Python workload (`kind: python_function`, `artifact` inline or content-hashed). The `Sandbox` trait is introduced now; Phase 1 ships only `SubprocessSandbox` — a restricted `subprocess` adapter explicitly documented as **insufficient for untrusted remote workloads**. Resource limits (`time_limit_s`), filesystem scoping (`read`/`write`), and capability enforcement (`granted_capabilities`) are enforced where practical. Docker/Podman isolation is deferred to Phase 2/3 but the trait boundary is real in Phase 1.
- **Alternatives:** Simulated execution + fake metering — rejected: would not demonstrate the sovereignty boundary. Full Docker isolation now — rejected: scope expansion, delays the milestone.
- **Consequences:** The loop `authorize → execute → evidence` is exercised end-to-end. Security review can later swap in `DockerSandbox` without changing the protocol.
- **Status:** Accepted

### D4 — Export: `evidence.jsonl` + `node.json`, verifiable with only public material

- **Decision:** Export bundle is the canonical form:
  ```
  bundle/
    node.json        # Node identity + public key (ed25519:<43 chars>)
    evidence.jsonl   # ordered, hash-chained Evidence records
    audit.jsonl      # relevant AuditRecords (when produced; may be empty in early Phase 1)
  ```
  `rtc verify ./bundle/` verifies the chain with **only the bundle and the node's public key** — no database, coordinator, network, or original node required. This satisfies **portable proof boundary** (see Invariants §5). Signatures are Ed25519 over `Evidence.hash` (raw 32 bytes) per `SIGNING.md` §4.2; chain hashes are SHA-256 over canonical JSON excluding `hash`/`signature`.
- **Alternatives:** SQLite dump as export — rejected: not portable, requires DB. Opaque tarball with custom format — rejected: hides the ledger; the ledger *is* the format.
- **Consequences:** Sovereignty is portable: a node can leave, and its history remains independently verifiable.
- **Status:** Accepted

### D5 — Policy engine: `deny` / `allow` / `allowlist` / `human_approval`, least-privilege, signed transition

- **Decision:** Node-local policy engine with four outcomes:
  - `denied` — no `Execution`, no `Evidence` (but an `Authorization{decision: denied}` is recorded, and an `AuditRecord{outcome: denied}` chains).
  - `granted` — `Authorization{granted_capabilities}` is the **minimum authority** necessary; `Sandbox` enforces exactly that grant.
  - `human_approval_required` — execution **halts**; workload enters a pending queue. `rtc approve <authorization_id>` produces a **signed, auditable state transition** (a new `Authorization` or an appended `AuditRecord` linking the approval), not a silent SQLite flag flip. `deny` ≠ `pending` — the distinction survives export and replay.
  - `allow` vs `allowlist` — `allow` permits if requirements ≤ delegation; `allowlist` permits only if `artifact.hash` is in an owner-maintained allowlist (content-addressed).
  - Default is `deny`. Policy is evaluated **entirely on the node** from its `Capability.delegation` and owner configuration.
- **Alternatives:** `human_approval` as interactive prompt — rejected: not testable, not auditable. `human_approval` stubbed as `denied` — rejected: collapses a meaningful state. Silent flag mutation — rejected: breaks auditability.
- **Consequences:** The authorization boundary is both least-privilege and auditable. The queue is the seam for future UI without changing the protocol.
- **Status:** Accepted

### D6 — Protocol primitives: dependency-light, zero-framework core

- **Decision:** Primitives live in `rtc/protocol` with **zero framework deps** (stdlib + `cryptography` for Ed25519; `blake3` crate/binding optional). Specific primitives:
  1. **Canonical serialization** — byte-identical to `SIGNING.md` §2 (sorted keys, UTF-8, no whitespace, `signature`/`hash` excluded, recursive sort).
  2. **Hashing** — SHA-256 (stdlib `hashlib`) and Blake3 (explicit dep), prefixed `sha256:<hex>` / `blake3:<hex>` for content hashes; bare SHA-256 hex for chain fields.
  3. **Ed25519** — `cryptography` (Ed25519) for keygen/sign/verify, base64url no padding with `ed25519:` prefix; keygen is local, private key never leaves node.
  4. **Validation** — every object validated against `protocol/v0/*.schema.json` (Draft 2020-12, `additionalProperties: false`, `protocol_version: "rtc/v0"` const) via `jsonschema`.
  - All other `rtc/*` packages depend on `rtc/protocol`, not the reverse. `rtc/protocol` is designed for future Rust interop (same canonical bytes → same hashes → same signatures).
- **Alternatives:** FastAPI/Pydantic in core — rejected: framework in protocol violates portability. Hand-rolled crypto — rejected: use established primitives.
- **Consequences:** Reference impl stays portable; Rust node can be a conformant peer, not a Python rewrite.
- **Status:** Accepted

### D7 — Private key never required for verification

- **Decision:** Verification is **public-material only**. A node signs locally with its private key; third-party verification requires only the node's `public_key` (from `node.json`) and the `evidence.jsonl` bundle. At no point does verification need the private key, a database, a coordinator, or network access.
- **Alternatives:** Verification that needs the original node's DB or private state — rejected: violates portability and sovereignty.
- **Consequences:** Export is proof, not just audit log.
- **Status:** Accepted

### D8 — Capability model: declared/measured/delegated, stubbed benchmark in Phase 1

- **Decision:** Full three-slice model from ADR-002 is retained, but Phase 1 implements:
  - `declared` — self-reported or derived from local discovery (CPU cores, memory, accelerators if present).
  - `measured` — **stub** trait returning fixed/placeholder values; real benchmarking (`psutil`, accelerator probes) deferred.
  - `delegation` — **owner's explicit grant**; only this slice is schedulable (future) and authorizable (now). Delegation is scoped, may be tighter than declared/measured.
- **Alternatives:** Full benchmarking now — rejected: expands scope, not needed to prove the authorization boundary. No delegated slice — rejected: would conflate discovery with authority.
- **Consequences:** Phase 1 proves the permission boundary; Phase 2/3 can harden measurement without changing the object.
- **Status:** Accepted

---

## 4. Phase 1 Milestone — Definition of Done

The checkpoint is **done** when a completely disconnected machine can, via CLI and Python API, without coordinator/network/DB:

1. `rtc node init` — generate Ed25519 keypair locally (private key `0600`, never transmitted), produce `node.json`.
2. `rtc capability show` — display `Capability{declared, measured(stub), delegation}` with delegation respected by the policy engine.
3. `rtc workload submit ./workload.json` — ingest a `Workload` (validated against `workload.schema.json`, content-addressed), producing a queued item.
4. Node evaluates `Authorization` locally — `granted` / `denied` / `human_approval_required` per policy; `human_approval_required` halts until `rtc approve <id>` (signed, auditable transition).
5. If `granted`, `Sandbox(subprocess)` executes the workload with least-privilege `granted_capabilities`, produces `Execution` + metering.
6. Node appends signed, hash-chained `Evidence` to `evidence.jsonl` (and indexes it in SQLite/WAL); `verify_chain()` passes after crash-replay.
7. `rtc export ./bundle/` produces `node.json + evidence.jsonl (+ audit.jsonl)`; `rtc verify ./bundle/` passes on a different machine with only the bundle and public key.
8. All protocol objects validate against `protocol/v0/*.schema.json`; canonical serialization is byte-identical to `SIGNING.md`; test vectors (canonical, hash, sign, chain) pass.

See `docs/planning/phase-1-milestone.md` for the detailed task breakdown and runnable demo script.

---

## 5. Invariants (must hold for the entire phase)

1. **JSONL authoritative; SQLite rebuildable** — crash never leaves ambiguity about truth.
2. **Coordinator proposes, node authorizes** — no `Coordinator.execute`, no coordinator-held keys, even though no coordinator exists in Phase 1.
3. **Private key never leaves the node; verification needs only public material and the bundle** — portable proof boundary.
4. **Least privilege** — `Authorization.granted_capabilities` is minimum authority; `Sandbox` enforces exactly that.
5. **`human_approval_required` is a real, signed state** — `pending ≠ denied`, survives export and replay.
6. **Protocol-as-product** — `rtc/protocol` has zero framework deps; `cryptography` + `blake3`/`hashlib` + `jsonschema` only where needed.

---

## 6. Interfaces Introduced in Phase 1 (traits)

Phase 1 introduces the following seams as abstract interfaces in `rtc/` (Python `Protocol`/ABC). Only the minimal implementation ships now; the trait is the contract that later phases fulfill.

| Trait | Purpose | Phase 1 impl | Deferred |
|---|---|---|---|
| `NodeIdentity` | Keygen, load, sign, export `node.json` | `Ed25519NodeIdentity` (file `0600`) | OS keychain, rotation |
| `CapabilityProvider` | `declared` / `measured` / `delegation` | local discovery + stub benchmark | real benchmark suite |
| `PolicyEngine` | `deny/allow/allowlist/human_approval` | file-backed, deny-by-default | rich policy DSL |
| `Ledger` | `append` + `verify_chain` + `export` + `rebuild` | JSONL + SQLite projection | global audit chain |
| `Sandbox` | `prepare / execute / destroy` | `SubprocessSandbox` (trusted/dev) | `DockerSandbox` / `PodmanSandbox` |
| `WorkloadRunner` | Intake → authorize → execute → evidence | local queue dir | coordinator proposal path |

`Coordinator`, `Federation`, `Verifier`, `Accounting`, `HardwareAdapter` remain **unimplemented** in Phase 1 by design.

---

## 7. Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Subprocess sandbox gives false confidence for untrusted workloads | Explicit `trusted/dev only` labeling, `Sandbox` trait enforces capability boundary even in subprocess, Docker deferred but not hidden |
| Canonical JSON divergence across languages | Test vectors (`canonical-json/`, `hash/`, `sign/`, `chain/`) required to pass before milestone is accepted; Python `json.dumps(sort_keys, separators, ensure_ascii=False)` is the reference |
| Policy engine grows into an ad-hoc DSL | Phase 1 limits to four modes with explicit allowlist; richer policies are a later ADR |
| JSONL corruption (partial write) | WAL + `fsync` on append, `verify_chain` detects truncation, rebuild from last valid record |

---

## 8. References

- ADR-001, ADR-002
- `protocol/v0/*.schema.json`, `protocol/SIGNING.md`, `protocol/README.md`
- `docs/planning/phase-1-milestone.md` (companion)
- `docs/ROADMAP.md` — Phase 1

---

## 9. Decision

Adopt this narrow Phase 1 boundary. No scheduler, HTTP API, Docker adapter, Ollama integration, marketplace, or UI is introduced until the offline sovereignty loop above is demonstrated, tested against vectors, and reviewed.

