# ADR-007 — Inference Execution (ollama_inference) on Node-Local Model Backends

- **Status:** Proposed (design checkpoint — review before implementation)
- **Date:** 2026-08-23
- **Deciders:** Daniel Kliewer
- **Depends on:** ADR-001 (thesis/trust boundaries), ADR-002 (protocol objects + lifecycle),
  ADR-003 (Phase 1), ADR-004 (coordinator = untrusted proposer), ADR-005 (capability/delegation
  boundary), ADR-006 (container isolation, `Sandbox` trait), `protocol/v0/*.schema.json`,
  `protocol/SIGNING.md`, `rtc/sandbox/*`, `rtc/node/runner.py`

## 1. Context

Phases 1–3A proved the offline sovereignty loop and added isolated code execution
(`SubprocessSandbox` dev, `ContainerSandbox` isolated). The MVP goal (per the original
18-question charter) explicitly includes **local LLM inference** (Ollama / llama.cpp) as a
first-class workload kind alongside `python_function`.

The protocol already anticipates this: `workload.schema.json` permits `kind = "ollama_inference"`,
and `artifact.kind ∈ {inline, content_hash, image_ref}` can carry the prompt. What is missing is
the **node-side execution backend** that turns a signed `ollama_inference` workload into a
recorded, hash-chained, metered `Execution`/`Evidence` — plus the design decisions that keep this
inside the ADR-004/005/006 authority boundary.

Substrate available during design (verified live 2026-08-23):
- An OpenAI-compatible llama.cpp server on `http://localhost:8080` serving `ornith.gguf`
  (`/v1/chat/completions` works; deterministic at `temperature=0`; returns `reasoning_content`).
- An Ollama server on `http://localhost:11434` but only carrying the embed model
  `nomic-embed-text:latest` (no chat/generate model) — usable for embeddings, not completion.
- Docker daemon up (from ADR-006), available for any future isolated-inference path.

This ADR defines the **inference backend as a node-local, node-owned trust decision**, and the
mechanical rules that prevent the coordinator from (a) redirecting prompts to an attacker server,
(b) substituting an unapproved model, or (c) claiming verification of a non-deterministic output.

## 2. Decision

Introduce `InferenceSandbox : Sandbox` (`kind = "inference"`) behind the existing `Sandbox` trait.
It executes `ollama_inference` workloads by issuing an HTTP request to a **node-configured,
node-owned** model server, captures the completion, content-addresses the output, and returns a
`SandboxResult` with inference metering. `WorkloadRunner.sandbox_for(wl)` routes
`kind == "ollama_inference"` to `InferenceSandbox`.

### 2.1 The model server is node-local config — never workload/coordinator-controlled

**The inference endpoint URL and API style are a node-local configuration decision, not a field
the coordinator or workload may set.** The workload may name a *model identifier*
(`requirements.model`, e.g. `ornith.gguf`); the node maps that identifier to its own locally
available backend. This is the inference analogue of ADR-005's "execution authority only from
node-owned delegation": the coordinator proposes a job referencing a model; the node decides
which (if any) local backend serves it.

Rationale (authority boundary): if the coordinator or workload could supply the endpoint URL, a
malicious proposal could exfiltrate the prompt (which may be sensitive, author-signed input) to an
attacker-controlled server. Binding the endpoint to node config keeps prompt egress inside the
node operator's trust domain. The node config shape:

```yaml
inference:
  api_style: "openai"          # or "ollama"
  base_url: "http://localhost:8080"
  # model identifier -> resolved locally; if absent, node default model is used
  default_model: "ornith.gguf"
```

### 2.2 Fail-closed, never silent

If the node has no inference backend configured, or the configured backend is unreachable, or the
requested `requirements.model` is not present locally, `InferenceSandbox.run` returns `failed`
with `error ∈ {inference_backend_unavailable, model_unavailable}`. It MUST NOT:
- fall back to executing the prompt against an unconfigured/untrusted endpoint,
- substitute a different model silently (honesty: a different model would change the output hash),
- downgrade to the `SubprocessSandbox` dev path.

The lifecycle still records an honest hash-chained, signed `Evidence` with `status=failed`.

### 2.3 Determinism is a node responsibility, not assumed

LLM outputs are stochastic by default. For settlement-grade verification (ADR-002 MVP:
"heterogeneous verified redundant + hash"), the node requests **deterministic sampling**
(`temperature=0`, fixed `seed` where the backend supports it) so that redundant execution across
N nodes can be compared by exact output hash. The live `:8080` backend produced identical `pong`
at `temperature=0`, confirming the path is viable on the reference substrate.

If the node cannot guarantee determinism for the requested model, it MUST refuse
`verification.strategies` that assume exact-match (`deterministic`, `all_equal`) and require
`redundant:N` + `majority` quorum instead — see §2.5.

### 2.4 Output handling and privacy

- The prompt is taken from the signed workload (`artifact.inline_b64` / `content_hash`, plus
  `inputs[]` context) and sent **only** to the node-local backend.
- The completion text is hashed (`result_hash_algo` sha256/blake3) into `output_hashes`
  (`kind = "model_output"`). The raw completion is retained in the node's content-addressed
  artifact store and is returned to the author **only if** the workload declares that output as
  `outputs.required` — otherwise only the hash is published. This preserves prompt/completion
  confidentiality by default (no broadcast of potentially sensitive generations).
- `reasoning_content` (where present) is treated as part of the model output and hashed with it.

### 2.5 Verification semantics for non-deterministic output (epistemic honesty)

**We never assert the completion is "correct."** We assert *evidence of execution* and, where a
quorum is used, *corroboration across independent nodes*.

- **Single-node execution** produces an attested `model_output` hash + token metering. This is
  evidence, not verification of correctness.
- **Settlement-grade** inference uses `verification.strategies = [redundant:N]` +
  `quorum = [majority]` (already in protocol): N heterogeneous nodes run the same signed
  prompt/model; their output hashes are compared. Where determinism holds (§2.3), exact-hash
  comparison applies. Where it does not, nodes whose hash diverges from the majority are recorded
  as a **divergence** — surfaced honestly, never silently discarded, never collapsed into a
  asserted-truth answer. This is the inference analogue of the news-surface honesty boundary
  (corroboration / divergence / un-corroborated — not fact-claim).

### 2.6 Metering

`SandboxResult.metering` for inference carries (in addition to the existing
`cpu_seconds` / `memory_peak_mb`, and the already-supported `accelerator_seconds`,
`vram_peak_mb`, `network_egress_bytes`):
- `tokens_prompt`, `tokens_completion` (from the backend `usage` field).

These feed `Execution.metering` (schema already supports the accelerator/vram/egress fields).
Token counts are **measured by the node from the backend response**, not self-reported by the
workload.

## 3. Required protocol/schema changes (implementation slice)

1. `protocol/v0/workload.schema.json`
   - Add `requirements.model` (`type: string`, description: "Model identifier served by the node's
     local backend, e.g. ornith.gguf. Required for kind=ollama_inference.") — optional at the
     `requirements` object level, required-by-kind handled in validation.
2. `protocol/v0/execution.schema.json`
   - Add `"inference"` to `sandbox.kind` enum.
3. `rtc/sandbox/__init__.py` — export `InferenceSandbox`.
4. `rtc/sandbox/inference.py` — new `InferenceSandbox(Sandbox)`: builds the HTTP request to the
   node-local backend (OpenAI `/v1/chat/completions` or Ollama `/api/chat`), forces
   `temperature=0`, parses `usage`, hashes the completion, fails closed on missing backend /
   missing model / non-2xx.
5. `rtc/node/runner.py` — `sandbox_for` routes `kind == "ollama_inference"` to `InferenceSandbox`;
   `execute` already persists `Execution`/`Evidence`/audit and verifies the chain.

## 4. Non-goals (this ADR)

- No scheduler/ranking, registry/heartbeat, transport, marketplace, federation networking
  (deferred per prior checkpoints).
- No isolated-inference-via-container path in this slice (ADR-006 provides the container floor if
  a future isolated-inference need arises; inference here calls the node's own trusted backend).
- No embedding workloads in this slice (`:11434` only carries `nomic-embed-text`; embeddings are a
  separate `kind` deferred until needed).
- No prompt-template marketplace, no fine-tuning, no RAG assembly — the workload carries the
  prompt verbatim.
- No claim of output correctness; verification is corroboration/divergence only (§2.5).

## 5. Acceptance tests (mechanical, to be implemented)

1. **Node-local endpoint only** — a workload/coordinator-supplied endpoint URL is ignored; the
   node uses its own `inference.base_url`. A proposal naming an external URL cannot redirect the
   prompt off-node.
2. **Model gating** — a workload requesting a model the node does not have locally fails closed
   (`model_unavailable`), not silent substitution.
3. **Backend missing** — no `inference` config or unreachable backend → `failed` /
   `inference_backend_unavailable`, honest `Evidence` with `status=failed`, no subprocess downgrade.
4. **Happy path** — `ollama_inference` workload with a locally-available model produces
   `succeeded` `Execution` + hash-chained, signed `Evidence`; `output_hashes` contains the
   `model_output` hash; metering includes `tokens_prompt`/`tokens_completion`; ledger chain
   verifies.
5. **Determinism at temp=0** — repeated runs of the same signed prompt/model on the node produce
   identical output hashes (where the backend supports greedy determinism).
6. **Indistinguishability** — inference path produces the same sovereignty/evidence guarantees as
   Phase 1 `python_function` (hash-chained, signed, verifiable with public material only).
7. **Privacy default** — when the workload does not declare the model output as required, only the
   output hash is published; the raw completion stays node-local.
8. **No authority transfer** — coordinator proposal + node authorization + node-local execution;
   `Coordinator` still has no `execute` and cannot name the endpoint or model server.

## 6. Open questions (for review)

- Should `requirements.model` be strictly required for `ollama_inference`, or fall back to
  `inference.default_model`? (Recommend: required, fail-closed if unknown — explicit is safer.)
- For backends without deterministic sampling (§2.3), do we hard-block `all_equal` verification
  (recommend yes) or allow a similarity-threshold quorum (defer — needs a verifier model)?
- Embeddings (`nomic-embed-text` on :11434) as a future `kind=embedding` — defer to a follow-up
  ADR rather than widen this one.
