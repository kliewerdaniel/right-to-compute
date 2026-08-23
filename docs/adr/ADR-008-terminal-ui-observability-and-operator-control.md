# ADR-008 — Terminal UI: Observability + Operator Control (Textual)

- **Status:** Proposed (design checkpoint — review before implementation)
- **Date:** 2026-08-23
- **Decider:** Daniel Kliewer
- **Depends on:** ADR-001 (thesis/trust boundaries), ADR-003 (Phase 1 node
  primitives), ADR-004 (coordinator = untrusted proposer), ADR-006 (sandbox
  trait), ADR-007 (inference execution), `cli/main.py`, `rtc/node/runner.py`,
  `rtc/ledger/ledger.py`, `rtc/verify/bundle.py`, `protocol/v0/*.schema.json`

## 1. Context

Phase 1–3B proved the offline sovereignty loop on the command line (`cli/main.py`):
a node can establish identity, declare capability, enforce policy, authorize,
execute (subprocess / container / inference), record hash-chained signed evidence,
and export it for air-gapped verification. Every one of those operations already
exists as a headless function behind `WorkloadRunner`, `Ledger`, `PolicyEngine`,
`CapabilityProvider`, `NodeIdentity`, and `verify_bundle`.

What does not exist is a **live operator surface** — a single place to watch the
node breathe (identity, capability, policy, pending workloads, the evidence
ledger, the hash chain) and to act as the **human authority point** that the
`human_approval_required` policy path demands. Today that requires stringing
together a half-dozen `rtc ...` invocations and reading raw JSON. For the Phase 6
heterogeneous-cooperative demo and for day-to-day operation, a terminal UI is the
natural fit: zero browser, fully local/offline, Python-native, and consistent with
the sovereignty ethos (the UI is a *view + a keystroke into existing authority*,
never a new power).

This ADR defines the UI as a thin, read-mostly operator console that **drives the
exact same headless operations the CLI drives**. It introduces no new authorization,
no new capability, no network surface, and never touches the private key except
through `WorkloadRunner` (which already owns it). The UI is a convenience surface
over proven code — its failure must degrade to "use the CLI", not to "node
compromised".

## 2. Decision

Build a **Textual** TUI (`ui/`) with the core-loop model: **observe → act**. The
UI is a frontend to `WorkloadRunner` / `Ledger` / `PolicyEngine` /
`CapabilityProvider` / `NodeIdentity` / `verify_bundle`. It is launched as
`rtc ui --data-dir <dir>` (a new subcommand in `cli/main.py`) or directly via
`ui/main.py`.

### 2.1 Form factor and dependency placement

- **Textual** (`textual>=0.80`, currently `8.2.8` on PyPI — genuine Textualize
  package, author Will McGugan) is the only UI dependency.
- Textual is a **UI-only dependency**, installed into the same interpreter but
  **imported only inside `ui/`**. The `rtc/protocol`, `rtc/node`, `rtc/sandbox`,
  `rtc/ledger`, `rtc/verify`, `rtc/policy`, `rtc/capability` packages keep
  **zero UI imports** — the framework-free core invariant from ADR-001/003 holds.
- Add to `pyproject.toml` as an **optional extra** `ui = ["textual>=0.80"]`, not a
  base dependency, so the core remains dependency-light and the sovereignty
  substrate can be installed without any TUI stack.
- Python: the runtime here is 3.9.6; Textual 8.x supports it. The TUI must not
  raise the project's `requires-python` (3.11 for core is already declared in
  `pyproject.toml` — verify Textual's floor is compatible; if 3.11 is required by
  core, the TUI inherits it; no change needed).

### 2.2 Screens / views (observability)

Each view is a Textual `Screen` or `Tab` that reads from the headless layer and
renders; none mutate state except the control actions in §2.3.

1. **Overview** — node id + display name, software version, public key (abbrev),
   data-dir; counts (workloads pending / authorized / executed / evidence records
   / audit records); chain tip `prev_hash`; last `verify_chain` status.
2. **Identity** — full `node.json` (read-only), self-signature valid indicator.
3. **Capability** — declared `capability.json` + current `delegation.json` slice
   (cpu_cores / memory_mb / network / trust_level / expires_at); trust_level badge.
4. **Policy** — current `policy.json` rendered (default mode, allowlist,
   human_approval_for); read-only here (editing is CLI/`policy set`).
5. **Workloads** — table of workloads in `data_dir/workloads/*.json` with state
   derived from presence of `authorizations/<id>.json` / `executions/<id>.json` /
   `evidence.jsonl` linkage; kind, strategy, verification kind, created_at.
6. **Evidence** — table from `Ledger.list_evidence()` (workload_id, node_id,
   execution_id, artifact_hash, metering summary, created_at, hash); select →
   detail pane showing the full signed evidence object + its hash-chain link.
7. **Audit** — table from `Ledger.list_audit()` (the closed-loop decision log).
8. **Verify** — runs `Ledger.verify_chain(public_key)` (live chain integrity) and
   `verify_bundle` over an exported bundle dir (operator picks a dir) → shows
   pass/fail + any errors. This is the operator's at-a-glance sovereignty check.

### 2.3 Control actions (operator authority point)

The TUI's *only* write paths are thin wrappers over existing `WorkloadRunner`
methods. They are the same operations the CLI exposes; the UI adds nothing new.

- **Submit workload** — file picker / inline-code box → `WorkloadRunner.submit(...)`.
  The workload-envelope builder that today lives inline in `cli/main.py`
  (`cmd_workload_submit`, lines 91-113: base64-wrap code, set `verification.kind`,
  default outputs, etc.) is **promoted into `rtc/node/runner.py` as a shared helper**
  (e.g. `WorkloadRunner.build_inline_workload(code, *, time_limit_s, ...)`). The CLI
  and the TUI both call that one helper, so there is a single source of truth and the
  TUI's submitted evidence is provably indistinguishable from the CLI's (§2.6.1).
  For `ollama_inference` kind, surface `requirements.model` + `prompt` inputs
  (ADR-007 §2.1: the model *identifier* only; the endpoint stays node-local).
- **Authorize** (`human_approval_required` off) → `WorkloadRunner.authorize(id)`.
- **Approve** (the human authority point for `human_approval_required` workloads)
  → `WorkloadRunner.approve(id)`. This is the explicit operator gesture that
  releases execution authority; it is gated behind a confirm dialog.
- **Execute** (granted workloads) → `WorkloadRunner.execute(id)` → show the
  resulting `Execution` + `Evidence` and append to the Evidence view.
- **Export bundle** → `WorkloadRunner.export_bundle(dir)` (operator picks dir).

Every control action is confirm-guarded where it grants authority (authorize /
approve / execute). The private key never leaves `WorkloadRunner`; the UI passes
only opaque workload ids and human-confirmed intent.

### 2.4 Data flow and authority invariants

```
UI (observe)  ──read──>  Ledger / NodeIdentity / CapabilityProvider / PolicyEngine
UI (act)      ──id only─> WorkloadRunner.(submit|authorize|approve|execute|export)
WorkloadRunner (owns key) ──signs──> evidence.jsonl / audit.jsonl
UI (verify)   ──read──>  Ledger.verify_chain / verify_bundle
```

- **No key in the UI.** The TUI never imports or holds `NodeIdentity.get_private_key()`;
  it calls `WorkloadRunner` methods that internally sign. (Verified: `cli/main.py`
  already follows this pattern — `runner.authorize/approve/execute` need no key arg.)
- **No policy bypass.** The UI cannot set policy or delegation; those remain CLI/
  `policy set` / `capability set` only (read-only in §2.2.4/3). This keeps the
  fail-closed authority boundary (ADR-004/005) intact.
- **No new network surface.** The TUI is local-only; it does not open a port or
  speak to a coordinator. (Coordinator networking is explicitly out of scope for
  all phases to date.)
- **Graceful degradation.** If `textual` is not installed, `rtc ui` must error with
  a clear "install extra: pip install 'right-to-compute[ui]'" message — never a
  silent fallback that performs authority actions through a weakened path.

### 2.5 Implementation sketch (files, no logic yet)

- `ui/__init__.py` — already present (skeleton).
- `ui/main.py` — `App` subclass; registers screens/tabs; `--data-dir` arg; lazy
  import of `textual` (so `import ui` without textual does not explode the core).
- `ui/screens.py` (or `ui/views/*.py`) — Overview, Identity, Capability, Policy,
  Workloads, Evidence, Audit, Verify screens.
- `ui/actions.py` — confirm-guarded wrappers over `WorkloadRunner` control methods.
- `ui/tests/test_ui.py` — import-safety (textual present), screen-construction
  smoke tests, and a **headless behavior** test: drive the control actions against
  a temp `data_dir` and assert the resulting `evidence.jsonl` / `audit.jsonl` are
  byte-for-byte equivalent to what `cli/main.py` produces for the same inputs
  (indistinguishability — the UI is a frontend, not a fork).

### 2.6 Acceptance tests (this ADR's bar)

1. **Indistinguishable evidence** — submitting + authorizing + executing a workload
   through the TUI produces `evidence.jsonl` / `audit.jsonl` identical (same hash
   chain, same signatures) to the CLI path for the same inputs. (Proves the UI is a
   true frontend, not a divergent execution path — mirrors the Phase 2A/3B
   indistinguishability acceptance bar.)
2. **Read-only boundaries** — Policy and Capability views expose no control that
   mutates `policy.json` / `delegation.json`.
3. **Authority confirmation** — `approve` / `authorize` / `execute` are guarded by a
   confirm dialog; dismissing does not mutate state.
4. **Missing-dependency degradation** — with `textual` absent, `rtc ui` exits with a
   clear install hint and performs no authority action.
5. **Verify view** — reflects `Ledger.verify_chain` pass/fail live; tampering with
   `evidence.jsonl` flips it to fail (reuses the existing tamper-detection property).
6. **Key isolation** — a grep/static test asserts `ui/` never references
   `get_private_key` or constructs an Ed25519 signer; signing happens only inside
   `WorkloadRunner`.

## 3. Consequences

### Positive

- Single live operator surface for the node; removes the raw-JSON friction that
  blocks the Phase 6 demo.
- The human authority point for `human_approval_required` becomes a deliberate,
  confirm-guarded gesture instead of a CLI flag.
- Zero new authority, zero new network surface, zero core dependency — the
  sovereignty boundary is unchanged.
- Textual is local/offline; the UI works air-gapped, matching the node's operating
  posture.

### Negative / costs

- One optional UI dependency (`textual`) — kept out of the core extra so
  sovereignty installs stay lean.
- A TUI is less shareable than a web dashboard for screenshots/demos; acceptable
  per the form-factor decision (Terminal TUI chosen over web).
- Terminal UX testing is harder to automate than CLI; mitigated by the
  headless-behavior indistinguishability test (§2.6.1) rather than pixel tests.

### Neutral

- The UI does not add coordinator/networking/scheduler — those remain deferred
  (ADR-004 federation seam, out of scope for all phases to date).

## 4. Alternatives considered

- **Local web dashboard (Flask + vanilla JS)** — rejected: adds an HTTP surface,
  a browser dependency, and a port to secure; heavier than the sovereignty ethos
  warrants for a single-operator node. (May be revisited for Phase 6 if a
  shareable demo surface is needed — but that would be a *separate* ADR.)
- **Read-only observability only** — rejected: the operator-control scope
  (submit/authorize/approve as the human authority point) was explicitly chosen;
  a read-only UI would leave `human_approval_required` approval without a first-class
  surface.
- **Extend `cli/main.py` with `--json`** — rejected as insufficient: it is a
  piping primitive, not an operator console; does not satisfy the live control need.

## 5. Resolved decisions (carried from design review)

- **Submit path:** the workload-envelope builder is promoted into
  `rtc/node/runner.py` as a shared helper (`WorkloadRunner.build_inline_workload`);
  both the CLI and the TUI call it. Single source of truth; the TUI does not
  re-implement envelope construction (prevents UI/CLI divergence, satisfies the
  indistinguishability acceptance test §2.6.1).
- **Refresh model:** views refresh on **action + screen focus only** — no background
  poll / timer. Keeps the UI side-effect-free when idle (no worker thread mutating
  state on a clock). The operator explicitly pulls current state by navigating or
  acting; the Verify view re-runs `verify_chain` on entry.
- **Inference prompt input:** file-based prompt submission (same shape as
  `workload submit --inline-code`) with a `requirements.model` identifier field; no
  endpoint URL field (node-local per ADR-007 §2.1).
