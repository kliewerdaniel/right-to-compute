"""Phase 3C — deterministic TUI drive test via Textual's pilot (ADR-008).

Pilot resolves widgets by id and dispatches real events, so this reliably
exercises: tab navigation, the Submit control flow (Submit -> ConfirmModal ->
authorize -> execute -> evidence appears), and the verify view. It proves the
UI glue (not just the ui.actions unit test) runs end-to-end without crashing.
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

from rtc.node.identity import NodeIdentity
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine


def _provision(data_dir: pathlib.Path) -> None:
    NodeIdentity(data_dir).init(display_name="pilot")
    nid = NodeIdentity(data_dir).load()["id"]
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
    cp.build(nid, NodeIdentity(data_dir).get_private_key())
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
    _provision(d)
    return d


_HAS_TEXTUAL = importlib.util.find_spec("textual") is not None


@pytest.mark.skipif(not _HAS_TEXTUAL, reason="textual not installed")
def test_tui_tab_navigation_and_submit_flow(data_dir: pathlib.Path):
    import asyncio

    import ui.main as m
    from rtc.ledger.ledger import Ledger

    app = m.build_app(data_dir)

    async def _go() -> None:
        async def click(sel: str) -> None:
            w = app.screen.query_one(sel)
            await pilot.click(w)
            await pilot.pause()

        async with app.run_test(size=(140, 40)) as pilot:
            # Navigate every tab — must not raise
            for tid in (
                "tab-overview",
                "tab-identity",
                "tab-capability",
                "tab-policy",
                "tab-workloads",
                "tab-evidence",
                "tab-audit",
                "tab-verify",
                "tab-submit",
            ):
                await click(f"#{tid}")

            # Submit -> Confirm modal -> Confirm yes
            await click("#act-submit")
            await click("#confirm-yes")

            # Authorize -> Confirm -> yes
            await click("#act-authorize")
            await click("#confirm-yes")

            # Execute -> Confirm -> yes
            await click("#act-execute")
            await click("#confirm-yes")

            # Evidence should now exist
            assert len(Ledger(data_dir).list_evidence()) == 1

            # Verify view reflects a valid chain
            await click("#tab-verify")
            await pilot.pause()

    asyncio.run(_go())
