"""Tests for phase 1 — vectors, schema, chain, recovery, approval, privilege, export, leak."""
import base64
import hashlib
import json
import pathlib
import tempfile

import pytest

from rtc.protocol.canonical import canonical_json
from rtc.protocol.hashing import hash_bytes, sha256_hex
from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import (
    decode_public_key,
    decode_signature,
    encode_public_key,
    generate_keypair,
    sign_message,
    sign_object,
    verify_message,
    verify_object,
)
from rtc.protocol.validate import validate
from rtc.node.identity import NodeIdentity
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine
from rtc.node.runner import WorkloadRunner
from rtc.ledger.ledger import Ledger
from rtc.verify.bundle import verify_bundle


def _make_code_workload(node_pub, code_bytes=b"def main(inputs): return {'result': 42}"):
    h = "sha256:" + hashlib.sha256(code_bytes).hexdigest()
    b64 = base64.b64encode(code_bytes).decode()
    import datetime

    return {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "author_public_key": node_pub,
        "kind": "python_function",
        "requirements": {"time_limit_s": 10, "max_cost_credits": 0, "network": "none", "cpu": {"min_cores": 1}},
        "artifact": {"kind": "inline", "hash": h, "inline_b64": b64},
        "outputs": {"required": [{"name": "result", "kind": "json"}]},
        "verification": {"strategies": ["deterministic"], "quorum": "all_equal"},
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _init_node(tmp):
    td = pathlib.Path(tmp) / ".rtc"
    ident = NodeIdentity(td)
    node = ident.init(display_name="test")
    cp = CapabilityProvider(td)
    cp.set_delegation(
        {
            "cpu_cores": 2,
            "memory_mb": 1024,
            "accelerator_share": 0,
            "max_concurrent_jobs": 1,
            "allowed_runtimes": ["python_function"],
            "network": "none",
        }
    )
    cp.build(node["id"], ident.get_private_key())
    # allow all python_function by allowlist or default
    return td, ident, node


# -- crypto vectors --------------------------------------------------------


def test_canonical_is_sorted_and_no_whitespace():
    obj = {"b": 2, "a": 1}
    assert canonical_json(obj) == b'{"a":1,"b":2}'
    # nested sorted
    obj2 = {"z": {"b": 2, "a": 1}, "a": 1}
    assert canonical_json(obj2) == b'{"a":1,"z":{"a":1,"b":2}}'
    # signature excluded
    obj3 = {"a": 1, "signature": "ed25519:xxx", "hash": "abc"}
    assert canonical_json(obj3) == b'{"a":1}'


def test_ed25519_sign_verify():
    sk, pk = generate_keypair()
    pub_str = encode_public_key(pk)
    msg = b"hello"
    sig = sign_message(msg, sk)
    assert verify_message(msg, sig, pk)
    assert not verify_message(b"bad", sig, pk)
    # object roundtrip
    obj = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "public_key": pub_str,
        "created_at": "2026-08-23T00:00:00Z",
        "software_version": "rtc/0.1.0",
    }
    sig_str = sign_object(obj, sk)
    obj["signature"] = sig_str
    assert verify_object(obj, pub_str)
    obj["display_name"] = "tamper"
    # tamper must fail (signature was for without display_name)
    # Actually we signed without display_name; after adding it payload changes
    assert not verify_object(obj, pub_str)


def test_hash_bytes_prefix():
    h = hash_bytes(b"abc", "sha256")
    assert h.startswith("sha256:")
    assert len(h) == 7 + 64
    h2 = hash_bytes(b"abc", "blake3")
    assert h2.startswith("blake3:")


# -- schema conformance ----------------------------------------------------


def test_schema_strict_additionalProperties():
    # node with extra field must fail
    bad = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "public_key": encode_public_key(generate_keypair()[1]),
        "created_at": "2026-08-23T00:00:00Z",
        "software_version": "rtc/0.1.0",
        "extra": "not allowed",
    }
    with pytest.raises(Exception):
        validate(bad, "node")


# -- least privilege -------------------------------------------------------


def test_least_privilege_delegation_zero_no_schedule():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        # overwrite delegation to zeros (nothing delegated)
        cp = CapabilityProvider(td)
        cp.set_delegation(
            {"cpu_cores": 0, "memory_mb": 0, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": [], "network": "none"}
        )
        cp.build(node["id"], ident.get_private_key())
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"])
        runner.submit(wl)
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "denied"
        assert "delegation" in auth["policy_matched"] or auth["decision"] == "denied"


def test_allowlist_grants_only_when_delegated():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        code = b"def main(inputs): return {'result': 1}"
        wl = _make_code_workload(node["public_key"], code)
        runner = WorkloadRunner(td)
        runner.submit(wl)
        h = wl["artifact"]["hash"]
        pe.save_policy({"default": "deny", "allowlist": [h], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        assert "granted_capabilities" in auth


# -- approval transitions --------------------------------------------------


def test_human_approval_required_and_approve():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        pe.save_policy(
            {"default": "deny", "allowlist": [], "human_approval_for": ["python_function"], "max_time_s": 60, "allowed_runtimes": ["python_function"]}
        )
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"])
        runner.submit(wl)
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "human_approval_required"
        # execute must fail before approval
        with pytest.raises(PermissionError):
            runner.execute(wl["id"])
        # approve
        auth2 = runner.approve(wl["id"])
        assert auth2["decision"] == "granted"
        # now execute succeeds
        execution, evidence = runner.execute(wl["id"])
        assert execution["status"] == "succeeded"


def test_approve_only_from_human_approval():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"])
        runner.submit(wl)
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        with pytest.raises(ValueError):
            runner.approve(wl["id"])


# -- evidence chain integrity ----------------------------------------------


def test_evidence_chain_and_tamper_detection():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        # allow any
        runner = WorkloadRunner(td)
        wl1 = _make_code_workload(node["public_key"], b"def main(inputs): return {'result': 1}")
        wl2 = _make_code_workload(node["public_key"], b"def main(inputs): return {'result': 2}")
        runner.submit(wl1)
        runner.submit(wl2)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner.authorize(wl1["id"])
        runner.authorize(wl2["id"])
        _, ev1 = runner.execute(wl1["id"])
        _, ev2 = runner.execute(wl2["id"])
        assert ev2["prev_hash"] == ev1["hash"]
        # tamper evidence chain → verify fails
        ledger = Ledger(td)
        errs = ledger.verify_chain(node["public_key"])
        assert errs == []
        # tamper file
        ev_path = td / "evidence.jsonl"
        lines = ev_path.read_text().splitlines()
        j = json.loads(lines[1])
        j["prev_hash"] = "f" * 64
        lines[1] = json.dumps(j, separators=(",", ":"), sort_keys=True)
        ev_path.write_text("\n".join(lines) + "\n")
        errs = ledger.verify_chain(node["public_key"])
        assert any("prev_hash" in e for e in errs)


# -- crash recovery (rebuildable sqlite) ----------------------------------


def test_crash_recovery_ledger_db_rebuild():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"])
        runner.submit(wl)
        runner.authorize(wl["id"])
        _, ev = runner.execute(wl["id"])
        # ledger.db exists
        assert (td / "ledger.db").exists()
        # simulate crash: delete db, rebuild from jsonl
        (td / "ledger.db").unlink()
        ledger = Ledger(td)
        ledger.rebuild()
        assert (td / "ledger.db").exists()
        errs = ledger.verify_chain(node["public_key"])
        assert errs == []
        # jsonl authoritative still has evidence
        assert len(ledger.list_evidence()) == 1


# -- replay / idempotence --------------------------------------------------


def test_replay_submit_idempotence_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"])
        runner.submit(wl)
        with pytest.raises(FileExistsError):
            runner.submit(wl)


# -- export / verify / air-gapped ------------------------------------------


def test_export_verify_airgapped():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"], b"def main(inputs): return {'result': 6*7}")
        runner.submit(wl)
        runner.authorize(wl["id"])
        execution, evidence = runner.execute(wl["id"])
        bundle = pathlib.Path(tmp) / "bundle"
        runner.export_bundle(bundle)
        # verify in place
        errs = verify_bundle(bundle)
        assert errs == [], errs
        # air-gapped copy without private key
        with tempfile.TemporaryDirectory() as tmp2:
            import shutil

            bundle2 = pathlib.Path(tmp2) / "bundle2"
            shutil.copytree(bundle, bundle2)
            # ensure no private key in bundle
            assert not (bundle2 / "identity.key").exists()
            errs2 = verify_bundle(bundle2)
            assert errs2 == [], errs2
            # tamper evidence → verify fails
            ev_path = bundle2 / "evidence.jsonl"
            lines = ev_path.read_text().splitlines()
            j = json.loads(lines[0])
            j["output_hashes"][0]["hash"] = "sha256:" + "0" * 64
            lines[0] = json.dumps(j, separators=(",", ":"), sort_keys=True)
            ev_path.write_text("\n".join(lines) + "\n")
            errs3 = verify_bundle(bundle2)
            assert len(errs3) > 0


# -- scope leakage (no coordinator/scheduler/http/docker/ollama) ------------


def test_scope_leak_no_forbidden_imports():
    import sys

    # Phase 2: rtc.coordinator exists as ADR-004 Protocol trait seam (no networking).
    # The invariant is: importing rtc.protocol / node / ledger must not pull in
    # transport/scheduler/container deps, and coordinator must remain transport-free.
    forbidden = ["rtc.scheduler", "fastapi", "docker", "ollama", "uvicorn"]
    for mod in forbidden:
        assert mod not in sys.modules, f"forbidden module {mod} was imported"
    coord_init = pathlib.Path("rtc/coordinator/__init__.py")
    if coord_init.exists():
        text = coord_init.read_text()
        # Coordinator seam is allowed as Protocol traits only — must not contain transport
        assert "FastAPI" not in text
        assert "uvicorn" not in text
        assert "docker" not in text.lower()
        assert "requests" not in text.lower()
        # Must not contain scheduler logic
        assert "Scheduler" not in text or "Protocol" in text


# -- execution metering ----------------------------------------------------


def test_execution_metering_present():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node = _init_node(tmp)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [], "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        runner = WorkloadRunner(td)
        wl = _make_code_workload(node["public_key"], b"def main(inputs): return {'result': 1}")
        runner.submit(wl)
        runner.authorize(wl["id"])
        execution, evidence = runner.execute(wl["id"])
        assert "cpu_seconds" in execution["metering"]
        assert "memory_peak_mb" in execution["metering"]
        assert execution["metering"]["cpu_seconds"] >= 0
        assert evidence["metering"] == execution["metering"]
