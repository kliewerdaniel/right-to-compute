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

## Phase 2 — Coordinator (Reference)

- Registry, Scheduler (availability/locality/price/perf/reliability/trust), Dispatch-as-proposal
- `Coordinator` + `Federation` interfaces

## Phase 3 — Execution & Verification

- Workload spec, Hardware adapters (CPU → MPS → CUDA), Metering, Verification engine (deterministic, redundant N=2, test-vector), Settlement

## Phase 4 — Marketplace & Vouchers

- Cooperative pools, voucher issuance/redeem API, credit accounting (expiration/quotas/subsidies)

## Phase 5 — Simulation & Adversarial Testing

- 50–200 virtual nodes with churn/latency/malicious behavior; property tests for false compute, metering fraud, capability escape, poisoning

## Phase 6 — Demo

- Hetero cooperative: nodes join → advertise → LLM inference dispatched → isolated execution → independent verification → signed evidence → credit settlement
- Reproducible benchmarks vs centralized execution
