# Right-to-Compute — Roadmap

Dependency-ordered phases. Each phase has an ADR checkpoint; no phase commits design docs without review.

## Phase 0 — Spec (current)

- [x] ADR-001: Thesis, sovereignty, trust boundaries, non-goals
- [x] ADR-002: Protocol objects, lifecycle, interfaces
- [ ] `protocol/v0/` JSON schemas (Node, Capability, Workload, Authorization, Execution, Evidence, Verification, Settlement, Voucher, AuditRecord)
- [ ] Canonical JSON + signing + hashing spec

## Phase 1 — Node Sovereignty

- Identity (Ed25519), Capability discovery + benchmarking, Policy engine, Sandbox trait, Evidence ledger (SQLite + JSONL)
- Node enforces policy + records evidence while disconnected

## Phase 2 — Coordinator as Untrusted Proposal Layer

- [x] ADR-004: Authority boundary — what coordinator may propose vs what only node may authorize; proposal binding, replay protection, capability semantics, offline equivalence, federation seam, malicious-coordinator acceptance test
- [x] Phase 2A (mechanically enforced, local `f445b22c7279`): `DispatchProposal` schema + `validate_dispatch` in exact §5.4 order + expiry-bounded `ReplayStore` + `Coordinator`/`Federation` Protocol traits (no scheduler/transport) + adversarial harness (14 tests; 9 malicious proposal cases + indistinguishability + override + idempotency)
- [x] ADR-005: Capability discovery and delegation boundary — `declared → measured → delegated → authorized`; invariant: capability information may influence eligibility, only delegation + local authorization grants authority; advertisement/identity binding, declared vs measured, benchmark provenance/freshness, delegated slices, expiry/revocation, coordinator caching (TTL, advisory-only), stale handling, eligibility vs authorization, escalation prevention, withdrawal/invalidation, measurement ≠ execution evidence; adversarial Phase 2B acceptance (§14) — false/stale/revoked/expired/sig-bad measurement cases
- [ ] Phase 2B implementation: capability-indexing + delegation-expiry-revocation-stale validation (extension of `validate_dispatch`-family against current `delegation.json`, no scheduler, no benchmark execution, no transport) + adversarial harness per ADR-005 §14 (stale/false/revoked/expired/sig-bad/provenance cases)
- [ ] Registry + heartbeat + capability indexing (signed `Capability` ingestion, expiry, `trust_level` as ranking signal only) — after ADR-005
- [ ] Scheduling proposals + dispatch-as-proposal refinement (refine `ScheduleDecision`/`DispatchProposal` if needed; scheduler is untrusted proposer)
- [ ] `Coordinator` + `Federation` traits extended only as needed for registry/heartbeat shape (still no transport)
- [ ] Phase 2C: Scheduler — ranking/availability/locality/price/perf/reliability/trust over the delegation boundary proven by 2A+2B (intelligence distributed, authority local)

## Phase 3 — Execution & Verification

- Workload spec, Hardware adapters (CPU → MPS → CUDA), Metering, Verification engine (deterministic, redundant N=2, test-vector), Settlement

## Phase 4 — Marketplace & Vouchers

- Cooperative pools, voucher issuance/redeem API, credit accounting (expiration/quotas/subsidies)

## Phase 5 — Simulation & Adversarial Testing

- 50–200 virtual nodes with churn/latency/malicious behavior; property tests for false compute, metering fraud, capability escape, poisoning

## Phase 6 — Demo

- Hetero cooperative: nodes join → advertise → LLM inference dispatched → isolated execution → independent verification → signed evidence → credit settlement
- Reproducible benchmarks vs centralized execution
