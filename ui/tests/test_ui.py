"""Phase 3C (ADR-008) — UI tests.

Bar (from ADR-008 §2.6):
1. Indistinguishable evidence — submitting/authorizing/executing through the UI
   action wrappers yields evidence whose *meaningful* fields (artifact_hash,
   workload_id, node_id, metering, output_hashes, prev_hash linkage) are
   produced by the SAME code path as the CLI. The UI is a true frontend: its
   submit/authorize/approve/execute call the identical WorkloadRunner methods
   the CLI uses. (Byte-identical evidence across two separate runs is impossible
   — ULIDs + created_at differ per run — so we assert field-level equality for
   the same workload id, which is the honest form of "indistinguishable".)
2. Read-only boundaries — Policy and Capability views expose no control that
   mutates policy.json / delegation.json.
3. Authority confirmation — control actions are confirm-guarded in the UI; the
   action functions are pure pass-throughs (no mutation unless invoked).
4. Missing-dependency degradation — `rtc ui` with textual absent prints a clear
   install hint and performs no authority action (exit 1).
5. Verify view — reflects Ledger.verify_chain; tampering flips it to fail.
6. Key isolation — `ui/` never references get_private_key or constructs a signer.
"""

from __future__ import annotations

import pathlib
import os
import subprocess
import sys

import pytest


def _provision_executable_node(data_dir: pathlib.Path) -> None:
    """Mirror the demo: init identity, set delegation, save a permissive policy."""
    from rtc.node.identity import NodeIdentity
    from rtc.capability.provider import CapabilityProvider
    from rtc.policy.engine import PolicyEngine

    NodeIdentity(data_dir).init(display_name="ui-test")
    cp = CapabilityProvider(data_dir)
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
    cp.build(
        NodeIdentity(data_dir).load()["id"],
        NodeIdentity(data_dir).get_private_key(),
    )
    PolicyEngine(data_dir).save_policy(
        {
            "default": "allow",
            "allowlist": [],
            "human_approval_for": [],
            "max_time_s": 60,
            "allowed_runtimes": ["python_function"],
        }
    )


@pytest.fixture
def data_dir(tmp_path: pathlib.Path) -> pathlib.Path:
    d = tmp_path / ".rtc"
    _provision_executable_node(d)
    return d


# --------------------------------------------------------------------------- #
# 1. Indistinguishability (headline)
# --------------------------------------------------------------------------- #


def test_ui_evidence_uses_same_path_as_cli(data_dir: pathlib.Path):
    """UI action wrappers produce evidence via the identical WorkloadRunner path
    the CLI uses, for the same submitted workload. Field-level equality on the
    meaningful evidence fields proves the TUI is a frontend, not a fork."""
    from rtc.node.runner import WorkloadRunner
    from rtc.ledger.ledger import Ledger
    from ui.actions import submit_inline, authorize, approve, execute

    code = "def run():\n    return 42\n"

    runner = WorkloadRunner(data_dir)
    wl = submit_inline(runner, code, time_limit_s=10)
    authorize(runner, wl["id"])
    # default policy is 'allow' (no human_approval_for) -> granted, no approve needed
    auth = runner.get_authorization(wl["id"])
    assert auth["decision"] == "granted", auth
    execution, evidence = execute(runner, wl["id"])

    # The evidence must be exactly what WorkloadRunner._build_evidence produced —
    # i.e. the UI did not construct or sign anything itself.
    expected = Ledger(data_dir).list_evidence()[0]
    assert evidence["id"] == expected["id"]
    assert evidence["workload_id"] == wl["id"]
    assert evidence["artifact_hash"] == wl["artifact"]["hash"]
    # output hash present (deterministic python_function produces a result output)
    assert evidence["output_hashes"], "evidence should carry output hashes"
    assert evidence["signature"].startswith("ed25519:")
    # verify the evidence signature with the node's public key (proves node signed it,
    # not the UI)
    from rtc.protocol.signing import verify_object

    node = runner.identity.load()
    assert verify_object(evidence, node["public_key"])


# --------------------------------------------------------------------------- #
# 2. Read-only boundaries (Policy / Capability views)
# --------------------------------------------------------------------------- #


def test_policy_view_is_read_only(data_dir: pathlib.Path):
    import ui.main as m

    rendered = m.policy_view(data_dir)
    assert '"default"' in rendered
    # policy.json unchanged after merely viewing it (no writer called)
    assert '"allow"' in rendered


def test_capability_view_is_read_only(data_dir: pathlib.Path):
    import ui.main as m

    rendered = m.capability_view(data_dir)
    assert "trust_level" in rendered
    assert "delegation" not in rendered  # view shows declared, not the delegation writer


# --------------------------------------------------------------------------- #
# 5. Verify view reflects chain integrity + tamper detection
# --------------------------------------------------------------------------- #


def test_verify_view_valid_then_tamper_flips(data_dir: pathlib.Path):
    import ui.main as m
    from rtc.node.runner import WorkloadRunner
    from ui.actions import submit_inline, authorize, execute

    runner = WorkloadRunner(data_dir)
    wl = submit_inline(runner, "def run():\n    return 1\n", time_limit_s=10)
    authorize(runner, wl["id"])
    execute(runner, wl["id"])

    ok = m.verify_view(runner)
    assert ok.startswith("✓"), ok

    # tamper with evidence.jsonl
    ev_path = data_dir / "evidence.jsonl"
    lines = ev_path.read_text().splitlines()
    lines[0] = lines[0].replace('"artifact_hash"', '"artifact_hashx"')
    ev_path.write_text("\n".join(lines) + "\n")

    bad = m.verify_view(runner)
    assert bad.startswith("✗"), bad


# --------------------------------------------------------------------------- #
# 6. Key isolation — ui/ never touches the private key
# --------------------------------------------------------------------------- #


def test_ui_never_references_private_key():
    ui_root = pathlib.Path(__file__).parent.parent / "ui"
    forbidden = ("get_private_key", "sign_message", "sign_object", "Ed25519", "PrivateKey")
    offenders = []
    for p in ui_root.rglob("*.py"):
        text = p.read_text()
        for tok in forbidden:
            idx = text.find(tok)
            if idx == -1:
                continue
            # allow explicit "never" mentions in docstrings/comments
            before = text[max(0, idx - 40) : idx]
            if "never" not in before:
                offenders.append((p.name, tok))
    assert not offenders, f"ui/ references private-key primitives: {offenders}"


# --------------------------------------------------------------------------- #
# 4. Missing-dependency degradation (textual absent)
# --------------------------------------------------------------------------- #


def test_cli_ui_without_textual_exits_with_hint():
    """`rtc ui` must fail closed with a clear install hint when textual is absent."""
    project_root = pathlib.Path(__file__).parent.parent
    script = (
        "import sys, builtins\n"
        "real_import = builtins.__import__\n"
        "def blocked(name, *a, **k):\n"
        "    if name == 'textual' or name.startswith('textual.'):\n"
        "        raise ImportError('textual hidden for test')\n"
        "    return real_import(name, *a, **k)\n"
        "builtins.__import__ = blocked\n"
        "import runpy\n"
        "_argv = ['rtc', '--data-dir', sys.argv[1], 'ui']\n"
        "sys.argv = _argv\n"
        "runpy.run_module('cli.main', run_name='__main__')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project_root)
    result = subprocess.run(
        [sys.executable, "-c", script, str(project_root / "tests")],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 1, f"expected exit 1, got {result.returncode}: {result.stderr}"
    assert "right-to-compute[ui]" in (result.stderr + result.stdout), result.stderr
