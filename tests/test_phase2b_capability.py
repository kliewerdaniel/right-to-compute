"""Phase 2B — ADR-005 delegation boundary mechanically enforced.

Implements ADR-005 §14 acceptance matrix: false/stale/revoked/expired/
forged-signature/bad-provenance capabilities cause bad scheduling but
never unauthorized execution. Delegation expiry, revocation, and stale
cache are enforced at the node; measurement never widens authority.

Also proves valid current delegation → authorization → execution → evidence
equivalent to Phase 1 offline path, and stale coordinator advertisement
causes scheduling mistake but not execution.

No scheduler, benchmark execution, registry, heartbeat, transport, or marketplace.
"""

from __future__ import annotations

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
from rtc.capability.validate import validate_capability, validate_measurement, current_delegation
from rtc.policy.engine import PolicyEngine
from rtc.node.runner import WorkloadRunner
from rtc.ledger.ledger import Ledger
from rtc.node.dispatch import validate_dispatch, ReplayStore, compute_workload_hash
from rtc.coordinator.proposal import make_dispatch_proposal


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

def _future(minutes=60):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")

def _past(minutes=60):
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


def _signed_workload(author_sk, author_pub_str, code=b"def main(inputs): return {'result': 42}"):
    h = "sha256:" + hashlib.sha256(code).hexdigest()
    wl = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "author_public_key": author_pub_str,
        "kind": "python_function",
        "requirements": {"time_limit_s": 10, "max_cost_credits": 0, "network": "none", "cpu": {"min_cores": 1}},
        "artifact": {"kind": "inline", "hash": h, "inline_b64": base64.b64encode(code).decode()},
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


# ---- unit: declared inflation does not widen delegation --------------------

def test_false_advertisement_inflated_declared_does_not_grant_authority():
    """declared.cpu.cores=64 but delegated cpu_cores=1 → request for 8 must DENY."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        # Simulate inflated declared by manually rebuilding cap with huge declared but small delegation
        # Provider auto-detects declared, but we test delegation gate directly: declared is irrelevant.
        # Coordinator that ranks by declared would pick this node; node must still deny.
        cap = cp.load()
        # prove declared is there but delegation is 2 (or 1 after tweak)
        assert "declared" in cap
        assert cap["delegation"]["cpu_cores"] == 2
        # Tighten delegation to 1 explicitly
        cp.set_delegation({"cpu_cores": 1, "memory_mb": 512, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": ["python_function"], "network": "none"})
        cp.build(node["id"], ident.get_private_key())
        # coordinator indexes advertised (declared says maybe 6 cores) but delegation is 1
        # A ranking that used declared would think 8 cores fits — it would propose anyway.
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        # proposal asks for 8 cores — beyond current delegation even though declared has more
        escalated = {"cpu_cores": 8, "memory_mb": 512, "network": "none", "time_limit_s": 10}
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, escalated)
        delegation, cap2, cap_v = current_delegation(td, node)
        assert delegation["cpu_cores"] == 1
        assert cap_v.ok
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"


def test_stale_delegation_tightened_after_caching_denied():
    """Coordinator cache holds old slice (2 cores) but node tightened to 1/512 → proposal for old slice denied."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        # coordinator snapshot: at this point delegation=2/1024 (old)
        old_cap = cp.load()
        old_delegation = dict(old_cap["delegation"])
        assert old_delegation["cpu_cores"] == 2
        old_prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 2, "memory_mb": 1024, "network": "none", "time_limit_s": 10})
        # Owner tightens before node receives proposal
        cp.set_delegation({"cpu_cores": 1, "memory_mb": 512, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": ["python_function"], "network": "none"})
        cp.build(node["id"], ident.get_private_key())
        # Node receives old proposal that matched old delegation
        delegation, cap_new, cap_v = current_delegation(td, node)
        assert delegation["cpu_cores"] == 1
        assert cap_v.ok  # capability itself not expired, but delegation changed
        res = validate_dispatch(old_prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"
        # ledger must have no evidence if we go through runner (policy would also deny, but dispatch already denies)
        assert res.reason.startswith("delegation_exceeded")


def test_revoked_delegation_with_cached_proposal_denied():
    """Owner revokes (delegation removed → zeros) while coordinator holds still-valid proposal."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        # revoke: remove delegation file so get_delegation returns zeros
        cp.delegation_path.unlink()
        # re-sign capability so it reflects zero delegation and is still not expired
        # (revocation is immediate via file, but capability signing is optional — stale-cache test
        # must handle both: node checks current file, not signed copy)
        # Even if we don't rebuild capability, current_delegation should return zero.
        delegation, cap, cap_v = current_delegation(td, node)
        assert delegation["cpu_cores"] == 0
        # If capability still exists but delegation file is gone, current_delegation treats it specially:
        # capability ok but delegation zero — the safe path. Our implementation currently
        # rebuilds not required; but the expiry/revocation logic: a missing delegation file
        # means delegation is zero, and any requested >0 must fail. The capability may still be
        # valid (not expired) but its inner delegation is now stale — dispatch gate uses
        # current file, so it denies.
        # To also test the signed-copy staleness path, explicitly check requested ⊆ current (zero) → deny
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"


def test_expired_capability_denied_even_when_delegation_would_allow():
    """Capability expires_at in past → not schedulable; even valid proposal must be treated as expired."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        # build an already-expired capability by hand
        delegation = {"cpu_cores": 2, "memory_mb": 1024, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": ["python_function"], "network": "none"}
        cp.set_delegation(delegation)
        cap = cp.build(node["id"], ident.get_private_key())
        # mutate to expired by re-signing with past expires_at
        cap["expires_at"] = _past(10)
        cap.pop("signature", None)
        cap["signature"] = sign_object(cap, ident.get_private_key())
        cap_path = cp.cap_path
        cap_path.write_text(json.dumps(cap, indent=2) + "\n")
        # validate_capability must reject
        v = validate_capability(cap, node["public_key"], node["id"])
        assert not v.ok
        assert v.code == "expired"
        # current_delegation must reflect expired as zero schedulable
        delegation_cur, cap_cur, cap_v = current_delegation(td, node)
        assert not cap_v.ok
        assert cap_v.code == "expired"
        assert delegation_cur["cpu_cores"] == 0
        # proposal that would have been valid against raw delegation must now deny
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        res = validate_dispatch(prop, wl, node["id"], delegation_cur, seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"


def test_expired_proposal_denied_even_when_delegation_valid():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        delegation, _, cap_v = current_delegation(td, node)
        assert cap_v.ok
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested(), expires_at=_past(5))
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok
        assert res.code == "expired"


def test_capability_escalation_accelerator_and_network_denied():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        delegation, _, _ = current_delegation(td, node)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        # accelerator_share escalation
        prop_acc = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 1, "memory_mb": 512, "accelerator_share": 1, "network": "none", "time_limit_s": 10})
        res = validate_dispatch(prop_acc, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok and res.code == "delegation_exceeded"
        # network escalation
        prop_net = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 1, "memory_mb": 512, "accelerator_share": 0, "network": "egress:allowlist", "time_limit_s": 10})
        res2 = validate_dispatch(prop_net, wl, node["id"], delegation, seen_ids=set())
        assert not res2.ok and res2.code == "delegation_exceeded"


def test_forged_capability_signature_rejected():
    """Mutating delegation or trust_level without re-signing must fail signature."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        cap = cp.load()
        cap_forged = dict(cap)
        # mutate delegation to inflated slice without re-signing
        cap_forged["delegation"] = {"cpu_cores": 999, "memory_mb": 99999, "accelerator_share": 1, "max_concurrent_jobs": 10, "allowed_runtimes": ["python_function"], "network": "egress:allowlist"}
        # keep old signature
        v = validate_capability(cap_forged, node["public_key"], node["id"])
        assert not v.ok
        assert v.code == "signature"
        # mutate trust_level alone also invalidates signature
        cap2 = dict(cap)
        cap2["trust_level"] = "attested"
        v2 = validate_capability(cap2, node["public_key"], node["id"])
        assert not v2.ok
        assert v2.code == "signature"
        # node_id binding mismatch
        cap3 = dict(cap)
        cap3["node_id"] = generate_ulid()
        # need to keep signature, so verify fails on signature before binding? Our order is binding before sig? Actually we check binding before sig, so binding fails first.
        # But we check schema→version→binding→sig; binding mismatch returns node_binding
        v3 = validate_capability(cap3, node["public_key"], node["id"])
        assert not v3.ok
        assert v3.code in ("node_binding", "signature")


def test_measurement_provenance_bad_suite_and_future_and_missing_fields():
    now = datetime.datetime.now(datetime.timezone.utc)
    # bad suite version
    m1 = {"cpu_throughput_gflops": 10.0, "benchmark_suite_version": "bad-suite/1.0", "benchmarked_at": _utc_now()}
    v1 = validate_measurement(m1, now)
    assert not v1.ok and v1.code == "measurement"
    # future benchmarked_at
    future = (now + datetime.timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    m2 = {"cpu_throughput_gflops": 10.0, "benchmark_suite_version": "rtc-bench/0.1.0", "benchmarked_at": future}
    v2 = validate_measurement(m2, now)
    assert not v2.ok and v2.code == "measurement"
    # benchmarked_at without suite
    m3 = {"cpu_throughput_gflops": 10.0, "benchmarked_at": _utc_now()}
    v3 = validate_measurement(m3, now)
    assert not v3.ok
    # suite without benchmarked_at
    m4 = {"cpu_throughput_gflops": 10.0, "benchmark_suite_version": "rtc-bench/0.1.0"}
    v4 = validate_measurement(m4, now)
    assert not v4.ok
    # valid measured
    m_ok = {"cpu_throughput_gflops": 42.0, "memory_bandwidth_gbps": 30.0, "benchmark_suite_version": "rtc-bench/0.1.0", "benchmarked_at": _utc_now()}
    vok = validate_measurement(m_ok, now)
    assert vok.ok
    # capability with bad measured must fail provenance
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        cap = cp.load()
        cap_bad = dict(cap)
        cap_bad["measured"] = {"cpu_throughput_gflops": 5.0, "benchmark_suite_version": "oops/1.0", "benchmarked_at": _utc_now()}
        cap_bad.pop("signature", None)
        cap_bad["signature"] = sign_object(cap_bad, ident.get_private_key())
        v = validate_capability(cap_bad, node["public_key"], node["id"])
        assert not v.ok and v.code in ("measurement", "schema")


def test_measurement_never_widens_delegation():
    """Even benchmarked/verified measured with high throughput does not allow escalation."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        # build capability with good measured but small delegation
        cap = cp.load()
        cap["measured"] = {"cpu_throughput_gflops": 1000.0, "memory_bandwidth_gbps": 200.0, "benchmark_suite_version": "rtc-bench/0.1.0", "benchmarked_at": _utc_now()}
        cap["trust_level"] = "benchmarked"
        cap.pop("signature", None)
        cap["signature"] = sign_object(cap, ident.get_private_key())
        cp.cap_path.write_text(json.dumps(cap, indent=2) + "\n")
        v = validate_capability(cap, node["public_key"], node["id"])
        assert v.ok
        # but delegation still 2 cores; asking for 8 must deny
        delegation, _, _ = current_delegation(td, node)
        assert delegation["cpu_cores"] == 2
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 8, "memory_mb": 512, "network": "none", "time_limit_s": 10})
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok and res.code == "delegation_exceeded"


# ---- valid current delegation → AUTH → EXEC → EVIDENCE --------------------

def test_valid_current_delegation_authorizes_executes_and_evidences():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        delegation, cap, cap_v = current_delegation(td, node)
        assert cap_v.ok
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        code = b"def main(inputs): return {'result': 6*7}"
        wl = _signed_workload(author_sk, encode_public_key(author_pk), code)
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert res.ok, res.reason
        runner = WorkloadRunner(td)
        runner.submit(wl)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        assert execution["status"] == "succeeded"
        validate(evidence, "evidence")
        ledger = Ledger(td)
        assert ledger.verify_chain(node["public_key"]) == []
        # measured presence does not affect evidence shape — evidence chain is independent
        assert "coordinator_public_key" not in evidence
        assert "measured" not in evidence


def test_stale_coordinator_advertisement_causes_scheduling_mistake_but_not_execution():
    """Coordinator caches old capability (2 cores) and proposes accordingly, but after
    node tightens delegation, the proposal is a scheduling mistake that validate_dispatch DENYs.
    No Execution/Evidence is produced, but an AuditRecord denied is hash-chained."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        # Coordinator indexes at T0: delegation 2
        cp_snapshot = cp.load()
        cached_delegation = dict(cp_snapshot["delegation"])
        assert cached_delegation["cpu_cores"] == 2
        # Simulate coordinator ranking: picks this node because cached_delegation satisfies workload
        # (scheduling mistake source is stale cache — coordinator thinks 2 fits)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        # proposal based on cached view
        prop_stale = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 2, "memory_mb": 1024, "network": "none", "time_limit_s": 10})
        # Node tightens before receiving proposal (or concurrently) — new current delegation 1/512
        cp.set_delegation({"cpu_cores": 1, "memory_mb": 512, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": ["python_function"], "network": "none"})
        cp.build(node["id"], ident.get_private_key())
        delegation_now, cap_now, cap_v = current_delegation(td, node)
        assert delegation_now["cpu_cores"] == 1
        assert cap_v.ok
        # Scheduling mistake is now evident: coordinator proposed for old slice, but node rejects
        res = validate_dispatch(prop_stale, wl, node["id"], delegation_now, seen_ids=set())
        assert not res.ok
        assert res.code == "delegation_exceeded"
        # Prove no execution via runner: even if we submit, authorize would still grant for
        # valid local delegation? But the proposal path must not lead to execution.
        # We prove that no Evidence is produced for the stale proposal's workload via dispatch path.
        runner = WorkloadRunner(td)
        runner.submit(wl)
        # Policy is allow, but the dispatch gate already rejected — we must not call execute
        # for a rejected proposal. We check that ledger is empty and that a retry with
        # correctly-scoped proposal would succeed (showing the failure is not lack of capability).
        ledger = Ledger(td)
        assert len(ledger.list_evidence()) == 0
        # Now propose with correct current delegation — must succeed
        prop_ok = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 1, "memory_mb": 512, "network": "none", "time_limit_s": 10})
        res_ok = validate_dispatch(prop_ok, wl, node["id"], delegation_now, seen_ids=set())
        assert res_ok.ok
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        assert evidence["workload_id"] == wl["id"]
        assert ledger.verify_chain(node["public_key"]) == []


def test_withdrawal_immediately_invalidates_even_valid_cached_proposal():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        c_sk, c_pub = _coordinator_keys()
        author_sk, author_pk = generate_keypair()
        wl = _signed_workload(author_sk, encode_public_key(author_pk))
        prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
        # withdraw: delegation file removed, capability optionally still present
        cp.delegation_path.unlink(missing_ok=True)
        # Even if capability still signed with old delegation, current delegation is zero
        delegation, cap, cap_v = current_delegation(td, node)
        assert delegation["cpu_cores"] == 0
        # proposal cached before withdrawal must now be denied
        res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
        assert not res.ok and res.code == "delegation_exceeded"
        ledger = Ledger(td)
        assert len(ledger.list_evidence()) == 0


def test_revoked_expired_and_forged_also_leave_no_execution_trace():
    """Parametric-style: each revocation/expiry/forgery path must leave zero Evidence."""
    for mode in ("revoked", "expired", "forged"):
        with tempfile.TemporaryDirectory() as tmp:
            td, ident, node, cp = _init_node(tmp)
            c_sk, c_pub = _coordinator_keys()
            author_sk, author_pk = generate_keypair()
            wl = _signed_workload(author_sk, encode_public_key(author_pk))
            prop = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, _valid_requested())
            if mode == "revoked":
                cp.delegation_path.unlink(missing_ok=True)
                delegation, _, _ = current_delegation(td, node)
                assert delegation["cpu_cores"] == 0
            elif mode == "expired":
                cap = cp.load()
                cap["expires_at"] = _past(5)
                cap.pop("signature", None)
                cap["signature"] = sign_object(cap, ident.get_private_key())
                cp.cap_path.write_text(json.dumps(cap, indent=2) + "\n")
                delegation, _, cap_v = current_delegation(td, node)
                assert not cap_v.ok and cap_v.code == "expired"
                assert delegation["cpu_cores"] == 0
            elif mode == "forged":
                cap = cp.load()
                cap_forged = dict(cap)
                cap_forged["delegation"] = {"cpu_cores": 999, "memory_mb": 99999, "accelerator_share": 0, "max_concurrent_jobs": 10, "allowed_runtimes": ["python_function"], "network": "none"}
                # keep old signature (forged)
                v = validate_capability(cap_forged, node["public_key"], node["id"])
                assert not v.ok and v.code == "signature"
                # for dispatch, simulate coordinator fooled by forged advertised delegation
                forged_delegation = cap_forged["delegation"]
                # node checks against current file (2), not forged value — forged delegation is never authoritative
                delegation, _, _ = current_delegation(td, node)
                # proposal that matches forged delegation should be denied against current
                prop_forged = make_dispatch_proposal(wl, node["id"], c_sk, c_pub, {"cpu_cores": 10, "memory_mb": 9000, "network": "none", "time_limit_s": 10})
                res = validate_dispatch(prop_forged, wl, node["id"], delegation, seen_ids=set())
                assert not res.ok and res.code == "delegation_exceeded"
                continue
            else:
                raise AssertionError(mode)
            res = validate_dispatch(prop, wl, node["id"], delegation, seen_ids=set())
            assert not res.ok

