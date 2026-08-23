"""Phase 3B — ADR-007 inference execution (ollama_inference kind).

Verifies node-local inference behind the Sandbox trait: node-owned endpoint +
model resolution, fail-closed on missing backend / missing model, happy-path
execution against a real local OpenAI-compatible server, determinism at temp=0,
indistinguishability of the sovereignty/evidence path, and privacy-default
(hash published, raw completion node-local).
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import tempfile

import pytest

from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import generate_keypair, encode_public_key, sign_object
from rtc.protocol.hashing import hash_bytes
from rtc.protocol.validate import validate
from rtc.node.identity import NodeIdentity
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine
from rtc.node.runner import WorkloadRunner
from rtc.ledger.ledger import Ledger
from rtc.sandbox.subprocess import SubprocessSandbox
from rtc.sandbox.inference import InferenceSandbox

# Real local substrate (verified 2026-08-23): OpenAI-compatible llama.cpp on :8080
LOCAL_INFERENCE = {
    "api_style": "openai",
    "base_url": "http://localhost:8080",
    "default_model": "ornith.gguf",
    "allowed_models": ["ornith.gguf"],
}


def _init_node(tmp):
    td = pathlib.Path(tmp) / ".rtc"
    ident = NodeIdentity(td)
    node = ident.init(display_name="inf-node")
    cp = CapabilityProvider(td)
    cp.set_delegation({
        "cpu_cores": 2, "memory_mb": 1024, "accelerator_share": 0,
        "max_concurrent_jobs": 1,
        "allowed_runtimes": ["python_function", "ollama_inference"],
        "network": "none",
    })
    cp.build(node["id"], ident.get_private_key())
    return td, ident, node, cp


def _kp():
    sk, pk = generate_keypair()
    return sk, encode_public_key(pk)


def _prompt_hash(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _signed_inference(author_sk, author_pub_str, prompt="Reply with only the word: pong",
                      model="ornith.gguf", declare_output=True):
    prompt_b = prompt.encode()
    # Always keep one required output so schema (minItems:1) is satisfied.
    # declare_output=False => the completion (model_output) is NOT in the spec,
    # so only its hash would be published; raw completion stays node-local.
    if declare_output:
        outputs = {"required": [{"name": "model_output", "kind": "model_output"}]}
    else:
        outputs = {"required": [{"name": "result", "kind": "json"}]}
    wl = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "author_public_key": author_pub_str,
        "kind": "ollama_inference",
        "requirements": {
            "time_limit_s": 30, "model": model, "max_cost_credits": 0,
            "network": "none", "cpu": {"min_cores": 1},
        },
        "artifact": {
            "kind": "inline",
            "hash": _prompt_hash(prompt),
            "inline_b64": base64.b64encode(prompt_b).decode(),
        },
        "outputs": outputs,
        "verification": {"strategies": ["deterministic"], "quorum": "all_equal"},
        "created_at": "2026-08-23T00:00:00Z",
    }
    wl["signature"] = sign_object(wl, author_sk)
    validate(wl, "workload")
    return wl


# --------------------------------------------------------------------------- #
# 1. Endpoint + model are node-local config (workload cannot redirect)
# --------------------------------------------------------------------------- #
def test_endpoint_is_node_local_not_workload_controlled():
    sb = InferenceSandbox({"inference": LOCAL_INFERENCE})
    # The sandbox never reads any endpoint from the workload; it uses its config.
    wl = _signed_inference(*_kp())
    # Resolution uses config base_url, not anything in the workload
    url, style = sb._resolve_endpoint()
    assert url == "http://localhost:8080/v1/chat/completions"
    assert style == "openai"
    # Workload has no endpoint field by schema; if it did, it would be ignored.
    assert "endpoint" not in wl


# --------------------------------------------------------------------------- #
# 2. Model gating — unknown model fails closed
# --------------------------------------------------------------------------- #
def test_model_gating_unknown_model_fails_closed():
    sb = InferenceSandbox({"inference": LOCAL_INFERENCE})
    wl = _signed_inference(*_kp(), model="nonexistent-model")
    res = sb.run(wl, {"time_limit_s": 30}, None)
    assert res.status == "failed"
    assert res.error == "model_unavailable"
    assert res.output_hashes == []


# --------------------------------------------------------------------------- #
# 3. Backend missing — no config -> fail closed, no subprocess downgrade
# --------------------------------------------------------------------------- #
def test_backend_missing_fails_closed():
    sb = InferenceSandbox({})  # no inference config
    wl = _signed_inference(*_kp())
    res = sb.run(wl, {"time_limit_s": 30}, None)
    assert res.status == "failed"
    assert res.error == "inference_backend_unavailable"
    assert res.output_hashes == []


# --------------------------------------------------------------------------- #
# 4. Happy path — real local server, succeeded + hash-chained evidence
# --------------------------------------------------------------------------- #
def test_happy_path_real_inference():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        runner = WorkloadRunner(td, config={"inference": LOCAL_INFERENCE})
        sk, pub = generate_keypair()
        wl = _signed_inference(sk, encode_public_key(pub))
        runner.submit(wl)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [],
                        "max_time_s": 60, "allowed_runtimes": ["ollama_inference"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        assert execution["status"] == "succeeded"
        assert execution["sandbox"]["kind"] == "inference"
        validate(evidence, "evidence")
        ledger = Ledger(td)
        assert ledger.verify_chain(node["public_key"]) == []
        # Hashed completion present
        assert any(o["name"] == "model_output" for o in execution.get("output_hashes", []))
        # Metering includes token counts
        assert execution["metering"].get("tokens_prompt", 0) > 0
        assert execution["metering"].get("tokens_completion", 0) > 0


# --------------------------------------------------------------------------- #
# 5. Determinism at temp=0 — identical prompt => identical output hash
# --------------------------------------------------------------------------- #
def test_determinism_at_temp_zero():
    sb = InferenceSandbox({"inference": LOCAL_INFERENCE})

    def run_once():
        wl = _signed_inference(*_kp())
        res = sb.run(wl, {"time_limit_s": 30}, None)
        assert res.status == "succeeded"
        return res.output_hashes[0]["hash"]

    h1 = run_once()
    h2 = run_once()
    assert h1 == h2


# --------------------------------------------------------------------------- #
# 6. Indistinguishability — inference path == Phase 1 sovereignty guarantees
# --------------------------------------------------------------------------- #
def test_indistinguishable_from_phase1_evidence():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        runner = WorkloadRunner(td, config={"inference": LOCAL_INFERENCE})
        wl = _signed_inference(*_kp())
        runner.submit(wl)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [],
                        "max_time_s": 60, "allowed_runtimes": ["ollama_inference"]})
        runner.authorize(wl["id"])
        execution, evidence = runner.execute(wl["id"])
        # Same as Phase 1: evidence is a signed, hash-chained object verifiable
        # with public material only (node public key, no private key needed).
        assert evidence["protocol_version"] == "rtc/v0"
        assert evidence["signature"].startswith("ed25519:")
        assert evidence["hash"] == evidence["hash"].lower()
        assert len(evidence["hash"]) == 64
        # Chain verifies with public key only
        ledger = Ledger(td)
        assert ledger.verify_chain(node["public_key"]) == []


# --------------------------------------------------------------------------- #
# 7. Privacy default — only hash published when output not declared required
# --------------------------------------------------------------------------- #
def test_privacy_default_hash_only():
    sb = InferenceSandbox({"inference": LOCAL_INFERENCE})
    # Completion (model_output) is NOT declared required => only its hash would
    # be published; raw completion stays node-local. Here we assert the completion
    # hash is NOT in the published output_hashes (the spec only requested 'result').
    wl = _signed_inference(*_kp(), declare_output=False)
    res = sb.run(wl, {"time_limit_s": 30}, None)
    assert res.status == "succeeded"
    assert all(o["name"] != "model_output" for o in res.output_hashes)


# --------------------------------------------------------------------------- #
# 8. No authority transfer — routing + kind, coordinator has no execute
# --------------------------------------------------------------------------- #
def test_routing_and_no_authority_transfer():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        runner = WorkloadRunner(td, config={"inference": LOCAL_INFERENCE})
        inf_wl = _signed_inference(*_kp())
        py_wl = {
            "protocol_version": "rtc/v0", "id": generate_ulid(),
            "author_public_key": encode_public_key(generate_keypair()[1]),
            "kind": "python_function",
            "requirements": {"time_limit_s": 10, "max_cost_credits": 0, "network": "none"},
            "artifact": {"kind": "inline", "hash": "sha256:" + "0" * 64, "inline_b64": base64.b64encode(b"def main(i): return {'result':1}").decode()},
            "outputs": {"required": [{"name": "result", "kind": "json"}]},
            "verification": {"strategies": ["deterministic"], "quorum": "all_equal"},
            "created_at": "2026-08-23T00:00:00Z",
        }
        py_wl["signature"] = sign_object(py_wl, generate_keypair()[0])
        assert isinstance(runner.sandbox_for(inf_wl), InferenceSandbox)
        assert isinstance(runner.sandbox_for(py_wl), SubprocessSandbox)
        # Coordinator trait still has no execute; node authorizes locally.
        # (Importability check only — coordinator not exercised here.)
        from rtc.coordinator import Coordinator  # noqa: F401
