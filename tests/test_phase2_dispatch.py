"""Phase 2 — ADR-004 authority boundary mechanically enforced.

Single-slice adversarial harness for DispatchProposal: the coordinator is
untrusted proposer, never execution authority. No scheduler, no HTTP.

Covers:
  - wrong target node
  - modified workload after signing
  - invalid coordinator signature
  - invalid developer/workload signature
  - capability escalation
  - expired proposal
  - replayed proposal + idempotent no-second-execution
  - malformed / extra schema properties
  - protocol_version mismatch
  - valid proposal → authorization → execution → evidence
  - indistinguishability vs offline path
  - coordinator cannot override node DENY
"""

import base64
import datetime
import hashlib
import json
import pathlib
import tempfile

import pytest

from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import generate_keypair, encode_public_key, sign_object, verify_object
from rtc.protocol.hashing import hash_bytes
from rtc.protocol.canonical import canonical_json
from rtc.protocol.validate import validate
from rtc.node.identity import NodeIdentity
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine
from rtc.node.runner import WorkloadRunner
from rtc.ledger.ledger import Ledger
from rtc.node.dispatch import validate_dispatch, ReplayStore, compute_workload_hash
from rtc.coordinator.proposal import make_dispatch_proposal


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

def _future(minutes=5):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")

def _past(minutes=5):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def _init_node(tmp):
    td = pathlib.Path(tmp) / ".rtc"
    ident = NodeIdentity(td)
    node = ident.init(display_name="test-node")
    cp = CapabilityProvider(td)
    cp.set_delegation({
        "cpu_cores": 2,
        "memory_mb": 1024,
        "accelerator_share": 0,
        "max_concurrent_jobs": 1,
        "allowed_runtimes": ["python_function"],
        "network": "none",
    })
    cp.build(node["id"], ident.get_private_key())
    return td, ident, node, cp


def _signed_workload(author_sk, author_pub_str, code_bytes=b"def main(inputs): return {'result': 42}"):
    h = "sha256:" + hashlib.sha256(code_bytes).hexdigest()
    b64 = base64.b64encode(code_bytes).decode()
    wl = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "author_public_key": author_pub_str,
        "kind": "python_function",
        "requirements": {"time_limit_s": 10, "max_cost_credits": 0, "network": "none", "cpu": {"min_cores": 1}},
        "artifact": {"kind": "inline", "hash": h, "inline_b64": b64},
        "outputs": {"required": [{"name": "result", "kind": "json"}]},
        "verification": {"strategies": ["deterministic"], "quorum": "all_equal"},
        "created_at": _utc_now(),
    }
    wl["signature"] = sign_object(wl, author_sk)
    validate(wl, "workload")
    return wl


def _coordinator_keys():
    sk, pk = generate_keypair()
    return sk, encode_public_key(pk)


def _valid_requested():
    return {"cpu_cores": 1, "memory_mb": 512, "network": "none", "time_limit_s": 10}


# ---- unit validation of binding (no runner) -------------------------------

def test_wrong_target_node_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        other_node_id = generate_ulid()
        prop = make_dispatch_proposal(wl, other_node_id, c_sk, c_pub, _valid_requested())
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "target_mismatch"


def test_modified_workload_after_signing_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub, b"def main(inputs): return {'result': 1}")
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        # tamper workload after proposal signed — change artifact hash/inline code but not proposal workload_hash
        wl_tampered = dict(wl)
        wl_tampered["artifact"] = dict(wl["artifact"])
        bad_code = b"def main(inputs): return {'result': 999}"
        wl_tampered["artifact"]["hash"] = "sha256:" + hashlib.sha256(bad_code).hexdigest()
        # note: we keep original author signature (which no longer matches canonical?) — our check will catch workload_hash mismatch first
        res = validate_dispatch(prop, wl_tampered, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "workload_hash_mismatch"


def test_invalid_coordinator_signature_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        prop["signature"] = "ed25519:" + "A" * 86  # malformed valid-length but wrong sig
        # adjust to correct length: ed25519: + 86 chars base64url; use random chars that fail verify
        # actually use inverted signature
        from rtc.protocol.signing import decode_signature
        # flip last char
        sig = prop["signature"]
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "signature"


def test_invalid_developer_signature_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        # corrupt author signature
        wl_bad = dict(wl)
        wl_bad["signature"] = "ed25519:" + "A" * 86
        # recompute proposal workload_hash against original wl? Need proposal to match tampered wl hash
        # Recreate proposal with bad workload's canonical hash so that workload_hash check passes and signature check fails
        wh_bad = compute_workload_hash(wl_bad)
        prop = make_dispatch_proposal(wl_bad, node["id"], c_sk, c_pub, _valid_requested())
        # make_dispatch uses hash_bytes(canonical_json(wl_bad)) which already differs; it will create correct wh for bad wl
        # So validate should reach stage 6 and fail on workload_signature
        res = validate_dispatch(prop, wl_bad, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "workload_signature"


def test_capability_escalation_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        escalated = {"cpu_cores": 99, "memory_mb": 99999, "network": "none", "time_limit_s": 10}
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, escalated)
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"


def test_expired_proposal_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested(), expires_at=_past(1))
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "expired"


def test_replayed_proposal_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        seen = {prop["id"]}
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=seen)
        assert not res.ok
        assert res.code == "replay"


def test_malformed_extra_properties_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        prop["extra_forbidden"] = "should be rejected by additionalProperties:false"
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "schema"


def test_protocol_version_mismatch_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        prop["protocol_version"] = "rtc/v999"
        # need to re-sign for version mismatch? No — we keep signature; first check is protocol_version before signature, so signature check shouldn't matter; but we still test rejection path
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert not res.ok
        assert res.code == "protocol_version"


# ---- integration: proposal → validation → authorization → execution ----------

def test_valid_proposal_authorizes_executes_and_evidences():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        code = b"def main(inputs): return {'result': 6*7}"
        wl = _signed_workload(author_sk, author_pub, code)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        # node validation (mechanical gate)
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert res.ok, res.reason
        # policy gate (local authority)
        runner = WorkloadRunner(td)
        runner.submit(wl)
        # Simulate dispatch path: if validate_dispatch ok, proceed through PolicyEngine (runner.authorize)
        # Use allow-all policy for this test
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        assert execution["status"] == "succeeded"
        assert evidence["workload_id"] == wl["id"]
        # evidence must validate
        validate(evidence, "evidence")
        # chain must verify with node public key only (no coordinator key)
        ledger = Ledger(td)
        errs = ledger.verify_chain(node["public_key"])
        assert errs == []


def test_indistinguishability_vs_offline_path():
    """Coordinator-mediated evidence must be indistinguishable from offline evidence.
    Same workload executed offline (no proposal) and via valid proposal must both
    produce verify_bundle-compatible chains distinguishable only by availability, not sovereignty.
    """
    code = b"def main(inputs): return {'result': 'hello'}"
    # offline path
    with tempfile.TemporaryDirectory() as tmp_off:
        td_off, ident_off, node_off, cp_off = _init_node(tmp_off)
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl_off = _signed_workload(author_sk, author_pub, code)
        runner_off = WorkloadRunner(td_off)
        runner_off.submit(wl_off)
        pe = PolicyEngine(td_off)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth_off = runner_off.authorize(wl_off["id"])
        assert auth_off["decision"] == "granted"
        exec_off, ev_off = runner_off.execute(wl_off["id"])
        bundle_off = pathlib.Path(tmp_off) / "bundle_off"
        runner_off.export_bundle(bundle_off)
        from rtc.verify.bundle import verify_bundle
        assert verify_bundle(bundle_off) == []
    # dispatched path (same code, different tmp node)
    with tempfile.TemporaryDirectory() as tmp_disp:
        td_disp, ident_disp, node_disp, cp_disp = _init_node(tmp_disp)
        author_sk2, author_pk2 = generate_keypair()
        author_pub2 = encode_public_key(author_pk2)
        wl_disp = _signed_workload(author_sk2, author_pub2, code)
        c_sk, c_pub = _coordinator_keys()
        prop = make_dispatch_proposal(wl_disp, node_disp["id"], c_sk, c_pub, _valid_requested())
        res = validate_dispatch(prop, wl_disp, node_disp["id"], cp_disp.get_delegation(), seen_ids=set())
        assert res.ok
        runner_disp = WorkloadRunner(td_disp)
        runner_disp.submit(wl_disp)
        pe2 = PolicyEngine(td_disp)
        pe2.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth_disp = runner_disp.authorize(wl_disp["id"])
        assert auth_disp["decision"] == "granted"
        exec_disp, ev_disp = runner_disp.execute(wl_disp["id"])
        bundle_disp = pathlib.Path(tmp_disp) / "bundle_disp"
        runner_disp.export_bundle(bundle_disp)
        from rtc.verify.bundle import verify_bundle as vb2
        assert vb2(bundle_disp) == []
        # structural indistinguishability: both evidences have same required fields, same metering shape,
        # same chain properties — coordinator proposal is not recorded in evidence
        for key in ("protocol_version", "prev_hash", "workload_id", "node_id", "authorization_id", "execution_id", "artifact_hash", "input_hashes", "output_hashes", "metering", "hash", "signature"):
            assert key in ev_off and key in ev_disp
        # no coordinator fields leak into evidence
        assert "coordinator_public_key" not in ev_disp
        assert "target_node_id" not in ev_disp


def test_coordinator_cannot_override_node_deny():
    """Even if coordinator says 'granted', a deny-policy node must produce DENY and no execution."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        c_sk, c_pub = _coordinator_keys()
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        res = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=set())
        assert res.ok  # proposal binding is valid — coordinator did not mis-bind
        # but node's local policy denies unconditionally
        pe = PolicyEngine(td)
        pe.save_policy({"default": "deny", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        runner.submit(wl)
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "denied"
        with pytest.raises(PermissionError):
            runner.execute(wl["id"])
        # coordinator decision is irrelevant — evidence must not exist for denied workload
        ledger = Ledger(td)
        assert len(ledger.list_evidence()) == 0


def test_replay_is_idempotent_and_cannot_generate_second_execution():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        author_sk, author_pk = generate_keypair()
        author_pub = encode_public_key(author_pk)
        wl = _signed_workload(author_sk, author_pub)
        c_sk, c_pub = _coordinator_keys()
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        seen: set[str] = set()
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        runner.submit(wl)
        # first dispatch
        res1 = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=seen)
        assert res1.ok
        seen.add(prop["id"])
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        assert execution["status"] == "succeeded"
        # replay same proposal id — must be rejected before authorization/execution
        res2 = validate_dispatch(prop, wl, node["id"], cp.get_delegation(), seen_ids=seen)
        assert not res2.ok
        assert res2.code == "replay"
        # ledger must still have exactly one evidence, not two
        ledger = Ledger(td)
        assert len(ledger.list_evidence()) == 1
        assert ledger.list_evidence()[0]["id"] == evidence["id"]


def test_replay_store_expiry_pruning():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        store = ReplayStore(td)
        # add expired entry
        expired_id = generate_ulid()
        store.add(expired_id, _past(10))
        assert expired_id not in store.seen_ids()  # expired means not in active set
        # add live entry
        live_id = generate_ulid()
        store.add(live_id, _future(10))
        assert live_id in store.seen_ids()
        # prune removes expired
        store.prune()
        m = store.load()
        assert expired_id not in m
        assert live_id in m

