# Phase 1 — Node Sovereignty Milestone

Companion to **ADR-003**. This is the runnable definition of the first executable checkpoint — the **offline sovereignty loop**. No coordinator, no network, no HTTP API.

> **Question answered:** Can a completely disconnected machine independently establish identity, receive a workload, evaluate authorization, produce a signed execution record, append cryptographic evidence, and export it for third-party verification?
>
> **If yes:** sovereignty exists in code. The coordinator can be added later as an untrusted proposer.

---

## 1. Scope

### In

- Canonical serialization (`SIGNING.md` §2), SHA-256 + Blake3, Ed25519 keygen/sign/verify, `rtc/v0` schema validation.
- Evidence ledger: JSONL authoritative + SQLite/WAL rebuildable projection, `verify_chain()`.
- Node identity: persistent Ed25519 keypair, `node.json` export, private key never leaves node.
- Capability: `declared` (local discovery) + `measured` (stub) + `delegation` (owner grant, the only schedulable/authorizable slice).
- Policy engine: `deny` / `allow` / `allowlist` / `human_approval` + least-privilege `granted_capabilities`.
- Offline intake: `rtc workload submit ./workload.json` + `node.submit(workload)` (content-addressed, reproducible after original file deleted).
- Real execution: `Sandbox` trait with `SubprocessSandbox` (trusted/dev only), resource limits, capability enforcement, metering.
- Export + offline verify: `evidence.jsonl + node.json` bundle verified by `rtc verify ./bundle/` with only public material.

### Out (explicitly deferred)

Scheduler, `Coordinator`/`Federation`, HTTP/OpenAPI, Docker/Podman sandbox, hardware benchmarking, Ollama/CUDA/MPS adapters, marketplace/vouchers/settlement, UI.

---

## 2. Demo script (runnable, no network)

```bash
# 1 — Initialize node identity (local keygen, 0600, never transmitted)
rtc node init --name library-basement-mac
# → .rtc/node.json  (.rtc/keys/ed25519.sk  0600)

# 2 — Show capabilities (declared + measured stub + delegation)
rtc capability show

# 3 — Submit workloads (content-addressed, survives deletion of original file)
rtc workload submit ./examples/workload-hello.json
rtc workload submit ./examples/workload-allowlisted.json

# 4 — Policy outcomes (deny-by-default)
# workload-hello.json  →  Authorization{decision: granted}
# workload-allowlisted →  Authorization{decision: human_approval_required}  (artifact not in allowlist)
rtc authorization list
rtc authorization show <id>

# 5 — Human approval is a signed, auditable transition (not a flag flip)
rtc approve <authorization_id>   # → new signed Authorization / AuditRecord, not a silent UPDATE
rtc authorization show <id>      # → granted

# 6 — Execution (only if granted; least-privilege granted_capabilities enforced)
# SubprocessSandbox runs the workload, produces Execution + metering
rtc execution list
rtc evidence list

# 7 — Ledger is hash-chained and crash-recoverable
rtc ledger verify                # → verify_chain() over evidence.jsonl, rebuilds SQLite if needed
# Kill -9 during append, restart, verify again → passes at last valid record

# 8 — Export + third-party verification (no DB, no network, no private key)
rtc export ./bundle/
# → ./bundle/node.json
# → ./bundle/evidence.jsonl
# → ./bundle/audit.jsonl
# On a different machine / air-gapped:
rtc verify ./bundle/             # → chain valid, signatures valid, public key only
```

A single `pytest` suite must also exercise the programmatic path:

```python
node = NodeIdentity.load_or_create(tmp_path / ".rtc")
cap  = CapabilityProvider(node).current()
auth = PolicyEngine(node, cap).authorize(workload)  # deny / granted / human_approval_required
if auth.decision == "human_approval_required":
    auth = policy.approve(auth.id)                  # signed transition
if auth.decision == "granted":
    execution = SubprocessSandbox(auth).execute(workload)
    evidence  = Ledger(tmp_path).append(workload, auth, execution)
    assert Ledger(tmp_path).verify_chain()
    bundle = Ledger(tmp_path).export(tmp_path / "bundle")
    assert verify_bundle(bundle)  # public key only
```

---

## 3. Task breakdown (dependency-ordered)

### 3a — Protocol primitives (`rtc/protocol`)

| Task | Deliverable | Depends on |
|---|---|---|
| P1 | `canonical_json(obj) -> bytes` — sorted keys, UTF-8, no whitespace, `hash`/`signature` excluded, recursive sort | ADR-003 D6, `SIGNING.md` §2 |
| P2 | `hash_content(data: bytes, algo="sha256|blake3") -> "sha256:<hex>"` + `hash_canonical(obj) -> hex` | P1 |
| P3 | `Ed25519` — `generate()`, `sign(msg) -> "ed25519:<b64url>"`, `verify(msg, sig, pub)`, `pub = "ed25519:<43>"` | P2 |
| P4 | `validate(obj, schema_path)` — Draft 2020-12 against `protocol/v0/*.schema.json`, `additionalProperties` enforced, `protocol_version` const | — |
| Test vectors | `protocol/v0/test-vectors/{canonical-json,hash,sign,chain}/` — Rust-interop fixtures | P1–P4 |

### 3b — Node state (`rtc/node`, `rtc/ledger`, `rtc/policy`, `rtc/sandbox`)

| Task | Deliverable | Depends on |
|---|---|---|
| N1 | `NodeIdentity` — `init(name)`, `load()`, `sign()`, `export_public()`, file `0600`, `node.json` | P3 |
| N2 | `CapabilityProvider` — `declared` (cores/mem/accelerators), `measured` stub, `delegation` (file-backed, owner-edited), `current() -> Capability` | N1 |
| N3 | `PolicyEngine` — `authorize(workload, capability) -> Authorization{deny/allow/allowlist/human_approval + granted_capabilities}`, `approve(id) -> signed transition` | N2, P4 |
| N4 | `Ledger` — `append(evidence)`, `verify_chain()`, `rebuild()`, `export(bundle_dir)`, `fsync` on append, JSONL authoritative | P1–P3 |
| N5 | `Sandbox` trait + `SubprocessSandbox` — `prepare/execute/destroy`, least-privilege, `time_limit_s`, fs scoping, metering (`cpu_seconds`, `memory_peak_mb`) | N3 |
| N6 | `WorkloadRunner` — intake (file copy + content-address), `authorize → execute → evidence` orchestration, offline queue dir | N3–N5 |

### 3c — CLI + verification (`cli`)

| Task | Deliverable | Depends on |
|---|---|---|
| C1 | `rtc node {init, show}` | N1 |
| C2 | `rtc capability show` | N2 |
| C3 | `rtc workload submit <path>` + `rtc authorization {list, show}` + `rtc approve <id>` | N3, N6 |
| C4 | `rtc execution/evidence list` + `rtc ledger verify` | N4–N5 |
| C5 | `rtc export <dir>` + `rtc verify <bundle>` (public-key-only) | N4, P3 |

---

## 4. Acceptance criteria (all must pass)

1. **Vectors pass:** `protocol/v0/test-vectors/` canonical/hash/sign/chain fixtures pass on the reference impl.
2. **Offline loop:** Demo script above passes on a machine with networking disabled (airplane mode + `env -u http_proxy`).
3. **Portable proof:** `rtc verify ./bundle/` passes on a second `tmp_path` that never had the original DB or private key — only `node.json` + `evidence.jsonl`.
4. **Auditability:** `human_approval_required → approve → granted` produces a signed transition that survives export and replay; `verify_chain()` covers it.
5. **Least privilege:** An `Authorization{granted_capabilities: {cpu_cores: 1, memory_mb: 256, network: none}}` workload cannot escape those bounds in `SubprocessSandbox` (property test: try to allocate more, open network, write outside `/outputs` → denied/failed).
6. **Crash recovery:** Kill -9 mid-append, restart, `rtc ledger verify` passes at last valid record; SQLite is rebuilt from JSONL.
7. **No deferred scope leaked:** `grep -r Coordinator|Federation|FastAPI|docker` in `rtc/protocol` is clean; `rtc/sandbox` contains only `subprocess` adapter with `trusted/dev only` docstring.

---

## 5. Module map (Phase 1 only)

```
rtc/
  protocol/          # zero framework deps (P1–P4) — the standard
    canonical.py
    hashing.py
    signing.py
    validate.py
  node/              # N1 — identity
  ledger/            # N4 — JSONL + SQLite projection
  policy/            # N3 — deny/allow/allowlist/human_approval  (or rtc/node/policy)
  sandbox/           # N5 — Sandbox trait + SubprocessSandbox
  capability/        # N2 — CapabilityProvider  (or rtc/node/capability)
cli/
  main.py            # C1–C5
tests/
  test_vectors/
  test_offline_loop.py
  test_ledger_crash.py
  test_policy.py
protocol/v0/test-vectors/
```

Exact module names may shift during implementation; the trait boundaries above are the invariant.

---

## 6. References

- ADR-003, ADR-002, ADR-001
- `protocol/v0/*.schema.json`, `protocol/SIGNING.md`
- `docs/ROADMAP.md`

