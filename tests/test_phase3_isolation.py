"""Phase 3A — ADR-006 container isolation.

Verifies the isolation *contract* (security-critical logic) and fail-closed
behavior. This host has no Docker/Podman daemon, so real container execution
is not exercised; instead we test:

  1. availability detection (no runtime on PATH -> available False)
  2. fail-closed: run() when unavailable returns failed/container_runtime_unavailable
     and does NOT execute any code
  3. isolation argv contract: _build_run_args emits the hard-isolation flags
     and never mounts the identity key
  4. egress grant relaxes --network none
  5. resource mapping memory_mb -> --memory, cpu_cores -> --cpus
  6. no silent downgrade: isolated python_function with runtime missing ->
     authorized workload -> status=failed (not succeeded, not subprocess-executed)
  7. kind routing: container -> ContainerSandbox, python_function -> per config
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
from rtc.sandbox.container import ContainerSandbox
from rtc.sandbox.subprocess import SubprocessSandbox


def _init_node(tmp):
    td = pathlib.Path(tmp) / ".rtc"
    ident = NodeIdentity(td)
    node = ident.init(display_name="iso-node")
    cp = CapabilityProvider(td)
    cp.set_delegation({
        "cpu_cores": 2, "memory_mb": 1024, "accelerator_share": 0,
        "max_concurrent_jobs": 1, "allowed_runtimes": ["python_function", "container"],
        "network": "none",
    })
    cp.build(node["id"], ident.get_private_key())
    return td, ident, node, cp


def _signed_workload(author_sk, author_pub_str, kind="python_function",
                     code=b"def main(inputs): return {'result': 42}"):
    if isinstance(code, str):
        code_b = code.encode()
    else:
        code_b = code
    h = "sha256:" + hashlib.sha256(code_b).hexdigest()
    wl = {
        "protocol_version": "rtc/v0",
        "id": generate_ulid(),
        "author_public_key": author_pub_str,
        "kind": kind,
        "requirements": {"time_limit_s": 10, "max_cost_credits": 0, "network": "none", "cpu": {"min_cores": 1}},
        "artifact": {"kind": "inline", "hash": h, "inline_b64": base64.b64encode(code_b).decode()},
        "outputs": {"required": [{"name": "result", "kind": "json"}]},
        "verification": {"strategies": ["deterministic"], "quorum": "all_equal"},
        "created_at": "2026-08-23T00:00:00Z",
    }
    wl["signature"] = sign_object(wl, author_sk)
    validate(wl, "workload")
    return wl


def test_runtime_unavailable_detected():
    # Force a non-existent runtime binary so the test is independent of the
    # host's docker/podman state. The contract: no runtime binary => unavailable.
    sb = ContainerSandbox(runtime="nonexistent-docker-binary-xyz")
    assert sb.available is False
    assert sb.runtime_bin == "nonexistent-docker-binary-xyz"


def test_fail_closed_when_runtime_missing():
    # Force a non-existent runtime so no daemon contact is attempted.
    sb = ContainerSandbox(runtime="nonexistent-docker-binary-xyz")
    wl = _signed_workload(*_kp(), kind="container")
    res = sb.run(wl, {"memory_mb": 512, "cpu_cores": 1, "network": "none", "time_limit_s": 10},
                 pathlib.Path(tempfile.mkdtemp()))
    assert res.status == "failed"
    assert res.error == "container_runtime_unavailable"
    assert res.metering["cpu_seconds"] == 0
    assert res.output_hashes == []


def test_isolation_argv_contract():
    sb = ContainerSandbox(runtime="docker")  # force binary name even if missing
    wl = _signed_workload(*_kp(), kind="container")
    granted = {"memory_mb": 512, "cpu_cores": 1, "network": "none", "time_limit_s": 10}
    args = sb._build_run_args(wl, granted, pathlib.Path("/tmp/scratch"))
    s = " ".join(args)
    # Hard isolation floor present
    assert "--read-only" in args
    assert "--cap-drop" in args and "ALL" in args
    assert "--security-opt" in args and "no-new-privileges" in args
    assert "--user" in args and "1000:1000" in args
    assert "--network" in args and "none" in args
    # Resource ceilings
    assert "--memory" in args and "512m" in args
    assert "--cpus" in args and "1" in args
    # Identity key must NOT be mounted; only scratch /work
    assert "--mount" in args
    mount_idx = args.index("--mount")
    mount_spec = args[mount_idx + 1]
    assert "target=/work" in mount_spec
    assert "/identity.key" not in s
    assert "/.rtc" not in s
    # runtime binary leads
    assert args[0] == "docker"
    assert args[1] == "run"


def test_egress_grant_relaxes_network_none():
    sb = ContainerSandbox(runtime="docker")
    wl = _signed_workload(*_kp(), kind="container")
    granted = {"memory_mb": 512, "cpu_cores": 1, "network": "egress:allowlist", "time_limit_s": 10}
    args = sb._build_run_args(wl, granted, pathlib.Path("/tmp/scratch"))
    # No --network none when egress permitted
    if "--network" in args:
        idx = args.index("--network")
        assert args[idx + 1] != "none"
    # still isolated otherwise
    assert "--cap-drop" in args and "ALL" in args
    assert "--read-only" in args


def test_resource_mapping_edge():
    sb = ContainerSandbox(runtime="podman")
    wl = _signed_workload(*_kp(), kind="container")
    granted = {"memory_mb": 2048, "cpu_cores": 4, "network": "none", "time_limit_s": 30}
    args = sb._build_run_args(wl, granted, pathlib.Path("/tmp/scratch"))
    midx = args.index("--memory")
    assert args[midx + 1] == "2048m"
    cidx = args.index("--cpus")
    assert args[cidx + 1] == "4"


def test_isolated_python_function_fails_closed_no_downgrade():
    """Node opts python_function into isolation; runtime missing -> authorized
    workload fails closed (not succeeded via subprocess). Evidence is recorded
    as failed, hash-chained, signed."""
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        runner = WorkloadRunner(td, config={"python_function_isolated": True})
        author_sk, author_pk = generate_keypair()
        code = b"def main(inputs): return {'result': 7}"
        wl = _signed_workload(author_sk, encode_public_key(author_pk), kind="python_function", code=code)
        runner.submit(wl)
        pe = PolicyEngine(td)
        pe.save_policy({"default": "allow", "allowlist": [], "human_approval_for": [],
                        "max_time_s": 60, "allowed_runtimes": ["python_function"]})
        auth = runner.authorize(wl["id"])
        assert auth["decision"] == "granted"
        execution, evidence = runner.execute(wl["id"])
        # FAIL-CLOSED: must not have executed in a subprocess
        assert execution["status"] == "failed"
        assert execution["sandbox"]["kind"] == "container"
        validate(evidence, "evidence")
        ledger = Ledger(td)
        assert ledger.verify_chain(node["public_key"]) == []
        # No subprocess success: no output produced, empty output hashes
        assert execution.get("output_hashes", []) == []


def test_kind_routing_container_vs_python_function():
    with tempfile.TemporaryDirectory() as tmp:
        td, ident, node, cp = _init_node(tmp)
        # default config: python_function dev path
        runner = WorkloadRunner(td, config={})
        pf = _signed_workload(*_kp(), kind="python_function")
        assert isinstance(runner.sandbox_for(pf), SubprocessSandbox)
        c = _signed_workload(*_kp(), kind="container")
        assert isinstance(runner.sandbox_for(c), ContainerSandbox)
        # isolated config
        runner2 = WorkloadRunner(td, config={"python_function_isolated": True})
        pf2 = _signed_workload(*_kp(), kind="python_function")
        assert isinstance(runner2.sandbox_for(pf2), ContainerSandbox)


def _kp():
    sk, pk = generate_keypair()
    return sk, encode_public_key(pk)
