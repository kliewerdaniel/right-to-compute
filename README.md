# Right-to-Compute

**An open protocol for verifiable, owner-sovereign distributed computation.**

> A person should be able to own a machine, contribute its idle computational capacity to an open network, receive verifiable compensation for that contribution, and use the resulting network to access computational capacity themselves — without needing permission from a hyperscale cloud provider.

Right-to-Compute is infrastructure software, not a cryptocurrency project. The fundamental abstraction is **verifiable computational capacity**. Data centers are participants, not gatekeepers.

## Architectural Principle

> **The coordinator can propose computation; the node decides whether computation is authorized; the workload produces evidence; independent verification determines whether that evidence is acceptable; and settlement follows verified work.**

Ownership → Authority → Execution → Verification → Compensation remain separable and independently governable.

## Status

**Phase 0 — Docs-first / ADR-driven.** No implementation yet — protocol objects and lifecycle are being defined. See [`docs/adr/`](docs/adr/).

This is a public reference implementation under **Apache-2.0**. The protocol objects themselves are the product; this Python implementation is the first implementation of those objects.

## Protocol Objects (v0)

`Node` · `Capability` · `Workload` · `Authorization` · `Execution` · `Evidence` · `Verification` · `Settlement` · `Voucher` · `AuditRecord`

All objects are versioned JSON schemas. See `protocol/v0/` and `docs/adr/ADR-002-protocol-objects-and-lifecycle.md`.

## Lifecycle

```
REQUEST → INTENT → PLAN → SCHEDULING → AUTHORIZATION → DISPATCH → EXECUTION → OBSERVATION → EVIDENCE → VERIFICATION → SETTLEMENT → ARTIFACT → AUDIT
```

## Repository Structure

```
protocol/        # Versioned JSON schemas — the standard
rtc/             # Python reference implementation (dependency-light core)
  protocol/      # Object models, signing, hashing, ledger
  node/          # Daemon, capability discovery, policy engine, hardware adapters
  coordinator/   # Registry, scheduler, marketplace abstraction
  sandbox/       # Sandbox trait + docker/podman/subprocess adapters
  verification/  # Engine + strategies (deterministic, redundant, test-vector)
  ledger/        # SQLite + hash-chained JSONL
  accounting/    # Credits, vouchers, quotas
  sim/           # Virtual nodes, adversarial behaviors
  adapters/      # ollama, llama.cpp, cuda, mps, cpu
cli/             # rtc CLI
ui/              # FastAPI + vanilla HTML (3 routes: node / developer / cooperative)
tests/           # Property-based + adversarial + integration
examples/        # Cooperative demo
docs/adr/        # Decision records
```

## Design Documents

| Doc | Description |
|---|---|
| [ADR-001](docs/adr/ADR-001-thesis-and-trust-boundaries.md) | Thesis, sovereignty model, trust boundaries, non-goals |
| [ADR-002](docs/adr/ADR-002-protocol-objects-and-lifecycle.md) | Protocol objects, schemas, lifecycle, interfaces |

## Getting Started

> Implementation is in Phase 0. The `rtc` CLI and node daemon are not yet runnable. Follow the ADRs for the current spec; implementation will proceed dependency-ordered: Node sovereignty → Coordinator → Execution & Verification → Marketplace → Simulation → Demo.

```bash
# Future (not yet implemented)
pip install -e .
rtc node init
rtc node capabilities
rtc workload submit examples/inference-workload.json
```

## Contributing

Public from day one. See `LICENSE` (Apache-2.0). ADRs are the source of truth — propose changes via ADR before code.

## Hard Exclusions (v0)

No blockchain/token, no mandatory libp2p/DHT, no Kubernetes, no centralized payment processor, no proprietary cloud dependency, no distributed training, no shared-VRAM illusion, no coordinator-held private keys.

---

*This project learns explicitly from the `REQUEST → EVIDENCE → VERIFICATION → AUDIT` architecture proven in adjacent systems, but is a standalone clean implementation. The Right-to-Compute protocol is intended to become an independent infrastructure standard.*
