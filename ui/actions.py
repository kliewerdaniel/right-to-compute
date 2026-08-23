"""Operator control actions for the Right-to-Compute terminal UI.

These are thin, confirm-free pass-throughs over ``WorkloadRunner``. The TUI calls
them only AFTER an explicit human-confirm gesture (see ``ui/main.py`` confirm
modal) — the confirmation is a UI concern, kept out of these functions so they
stay pure and headlessly testable.

None of these functions touch the private key. Signing happens inside
``WorkloadRunner`` (which owns the key). The UI passes only opaque workload ids
and human-confirmed intent. This is the ADR-008 §2.4 authority invariant:
the TUI is a frontend, not a new authority.
"""

from __future__ import annotations

import pathlib
from typing import Any

from rtc.node.runner import WorkloadRunner


def submit_inline(
    runner: WorkloadRunner,
    code: str,
    *,
    kind: str = "python_function",
    time_limit_s: int = 30,
    model: str | None = None,
) -> dict:
    """Build + persist an inline-code workload via the shared builder (ADR-008 §2.3)."""
    wl = runner.build_inline_workload(code, kind=kind, time_limit_s=time_limit_s, model=model)
    return runner.submit(wl)


def submit_file(runner: WorkloadRunner, workload_path: str | pathlib.Path) -> dict:
    """Persist a pre-built workload JSON file."""
    return runner.submit(pathlib.Path(workload_path))


def authorize(runner: WorkloadRunner, workload_id: str) -> dict:
    """Evaluate policy and write the authorization record."""
    return runner.authorize(workload_id)


def approve(runner: WorkloadRunner, workload_id: str) -> dict:
    """Human authority point: release a human_approval_required workload (ADR-008 §2.3)."""
    return runner.approve(workload_id)


def execute(runner: WorkloadRunner, workload_id: str) -> tuple[dict, dict]:
    """Execute a granted workload; returns (execution, evidence)."""
    return runner.execute(workload_id)


def export_bundle(runner: WorkloadRunner, bundle_dir: str | pathlib.Path) -> pathlib.Path:
    """Export the node's evidence/audit bundle for air-gapped verification."""
    return runner.export_bundle(pathlib.Path(bundle_dir))


def verify_chain(runner: WorkloadRunner | None = None, data_dir: str | pathlib.Path | None = None) -> list[str]:
    """Run ledger chain integrity check; returns list of error strings (empty == ok)."""
    from rtc.ledger.ledger import Ledger

    ledger = Ledger(pathlib.Path(data_dir)) if data_dir is not None else Ledger(runner.data_dir)
    return ledger.verify_chain()
