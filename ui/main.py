"""Right-to-Compute terminal UI — observability + operator control (ADR-008).

A Textual app that is a *frontend* over the proven headless node layer
(``WorkloadRunner`` / ``Ledger`` / ``PolicyEngine`` / ``CapabilityProvider`` /
``NodeIdentity`` / ``verify_bundle``). It introduces no new authority, no network
surface, and never sees the private key — every authority action flows through
``WorkloadRunner`` which owns the key.

``textual`` is an optional extra; this module is only imported when the UI is
launched (via ``rtc ui``), so the core stays framework-free.
"""

from __future__ import annotations

import json
import pathlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # only for type-checkers; textual is an optional runtime dep
    from rtc.node.runner import WorkloadRunner

# --------------------------------------------------------------------------- #
# Pure read/derive helpers — no Textual, headlessly testable
# --------------------------------------------------------------------------- #


def _load_json(path: pathlib.Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def node_view(data_dir: pathlib.Path) -> str:
    from rtc.node.identity import NodeIdentity

    node = _load_json(data_dir / "node.json")
    if node is None:
        node = NodeIdentity(data_dir).load()
    keys = ("id", "display_name", "software_version", "created_at", "public_key")
    lines = [f"{k}: {node.get(k)}" for k in keys if k in node]
    return "\n".join(lines) or "(no node — run `node init`)"


def capability_view(data_dir: pathlib.Path) -> str:
    from rtc.capability.provider import CapabilityProvider
    from rtc.node.identity import NodeIdentity

    cap = _load_json(data_dir / "capability.json")
    if cap is None:
        cp = CapabilityProvider(data_dir)
        ident = NodeIdentity(data_dir)
        node = ident.load()
        cap = cp.build(node["id"], ident.get_private_key())
    lines = [f"node_id:     {cap.get('node_id')}", f"trust_level: {cap.get('trust_level')}"]
    decl = cap.get("declared", {})
    for k in ("cpu_cores", "memory_mb", "accelerator", "network"):
        if k in decl:
            lines.append(f"{k}:        {decl[k]}")
    if cap.get("expires_at"):
        lines.append(f"expires_at: {cap['expires_at']}")
    return "\n".join(lines)


def policy_view(data_dir: pathlib.Path) -> str:
    from rtc.policy.engine import PolicyEngine

    return json.dumps(PolicyEngine(data_dir).load_policy(), indent=2)


def workloads_rows(runner: "WorkloadRunner") -> list[tuple[str, str, str]]:
    """(id, kind, state) derived from filesystem presence — no new authority."""
    data_dir = runner.data_dir
    wd = data_dir / "workloads"
    if not wd.exists():
        return []
    rows: list[tuple[str, str, str]] = []
    execs = list((data_dir / "executions").glob("*.json")) if (data_dir / "executions").exists() else []
    executed_ids = set()
    for e in execs:
        ex = _load_json(e)
        if ex:
            executed_ids.add(ex.get("workload_id"))
    for p in sorted(wd.glob("*.json")):
        wl = _load_json(p)
        if not wl:
            continue
        wid = wl.get("id", "?")
        kind = wl.get("kind", "?")
        auth = (data_dir / "authorizations" / f"by_workload_{wid}.json")
        if wid in executed_ids:
            state = "executed"
        elif auth.exists():
            state = "authorized"
        else:
            state = "submitted"
        rows.append((wid, kind, state))
    return rows


def evidence_rows(runner: "WorkloadRunner") -> list[tuple[str, str, str, str]]:
    from rtc.ledger.ledger import Ledger

    out = []
    for ev in Ledger(runner.data_dir).list_evidence():
        metering = ev.get("metering", {})
        out.append(
            (
                ev.get("id", "?"),
                ev.get("workload_id", "?"),
                str(ev.get("artifact_hash", "?"))[:19],
                f"cpu={metering.get('cpu_seconds', 0)}s",
            )
        )
    return out


def audit_rows(runner: "WorkloadRunner") -> list[tuple[str, str, str, str]]:
    from rtc.ledger.ledger import Ledger

    out = []
    for a in Ledger(runner.data_dir).list_audit():
        out.append(
            (a.get("id", "?"), a.get("workload_id", "?"), a.get("outcome", "?"), a.get("created_at", "?")[:19])
        )
    return out


def verify_view(runner: "WorkloadRunner") -> str:
    from ui.actions import verify_chain

    errors = verify_chain(runner=runner)
    if not errors:
        return "✓ ledger chain valid: all hashes + signatures intact"
    return "✗ chain INVALID:\n" + "\n".join(f"  - {e}" for e in errors)


def overview_view(runner: "WorkloadRunner") -> str:
    node = _load_json(runner.data_dir / "node.json")
    nid = node.get("id", "(none)") if node else "(none)"
    chain = verify_view(runner)
    return (
        f"node:        {nid}\n"
        f"workloads:   {len(workloads_rows(runner))}\n"
        f"evidence:    {len(evidence_rows(runner))}\n"
        f"audit:       {len(audit_rows(runner))}\n"
        f"\n{chain}"
    )


# --------------------------------------------------------------------------- #
# Textual app (only reached when textual is installed)
# --------------------------------------------------------------------------- #


def build_app(data_dir: pathlib.Path) -> "object":
    """Construct the TUI App instance (no event loop launched). Used by ``run_ui``
    and by pilot-based tests."""
    from textual.app import App, ComposeResult
    from textual.containers import Vertical, Horizontal, Container
    from textual.widgets import (
        Header,
        Footer,
        Static,
        DataTable,
        Button,
        TextArea,
    )
    from textual.screen import ModalScreen

    data_dir = pathlib.Path(data_dir)

    class ConfirmModal(ModalScreen):
        """Confirm an authority action before it runs (ADR-008 §2.6.3)."""

        def __init__(self, message: str, action) -> None:
            super().__init__()
            self._message = message
            self._action = action

        def compose(self) -> ComposeResult:
            yield Vertical(
                Static(self._message, id="confirm-msg"),
                Horizontal(
                    Button("Confirm", id="confirm-yes"),
                    Button("Cancel", id="confirm-no"),
                ),
            )

        def on_button_pressed(self, event: Button.Pressed) -> None:
            if event.button.id == "confirm-yes":
                self._action()
            self.dismiss(True)

    class RTCApp(App):
        TITLE = "right-to-compute"
        SUB_TITLE = "operator console"
        CSS = """
        #tabs { height: auto; max-height: 5; layout: horizontal; overflow-x: auto; }
        #detail { height: 1fr; border: round $primary; }
        #ctl { height: 3; }
        DataTable { height: 1fr; }
        """

        BINDINGS = [("q", "quit", "Quit"), ("r", "refresh", "Refresh")]

        def __init__(self, data_dir: pathlib.Path) -> None:
            super().__init__()
            self._data_dir = data_dir
            from rtc.node.runner import WorkloadRunner

            self._runner: "WorkloadRunner" = WorkloadRunner(data_dir)
            self._last_wid: str | None = None

        def on_mount(self) -> None:
            self.query_one("#submit-panel", Vertical).display = False

        def compose(self) -> ComposeResult:
            yield Header()
            yield Horizontal(
                Button("Overview", id="tab-overview"),
                Button("Identity", id="tab-identity"),
                Button("Capability", id="tab-capability"),
                Button("Policy", id="tab-policy"),
                Button("Workloads", id="tab-workloads"),
                Button("Evidence", id="tab-evidence"),
                Button("Audit", id="tab-audit"),
                Button("Verify", id="tab-verify"),
                Button("Submit", id="tab-submit"),
                id="tabs",
            )
            yield Static(id="body")
            yield DataTable(id="body-widget")
            yield Container(id="detail")
            # Persistent submit panel (hidden until the Submit tab is opened).
            yield Vertical(
                Static(
                    "Submit inline workload (python_function by default).\n"
                    "Edit code below, then Submit → Authorize → Approve → Execute.\n"
                    "For ollama_inference, set kind + model identifier (node-local backend)."
                ),
                TextArea("def run():\n    return 42\n", id="code-input"),
                Horizontal(
                    Button("Submit", id="act-submit"),
                    Button("Authorize", id="act-authorize"),
                    Button("Approve", id="act-approve"),
                    Button("Execute", id="act-execute"),
                    Button("Export", id="act-export"),
                    id="ctl",
                ),
                id="submit-panel",
            )
            yield Footer()

        # -- body helpers --
        def _show_text(self, text: str) -> None:
            self.query_one("#submit-panel", Vertical).display = False
            body = self.query_one("#body", Static)
            body.display = True
            self.query_one("#body-widget", DataTable).display = False
            body.update(text)

        def _show_table(self, rows, columns) -> None:
            self.query_one("#submit-panel", Vertical).display = False
            self.query_one("#body", Static).display = False
            table = self.query_one("#body-widget", DataTable)
            table.clear(columns=True)
            table.add_columns(*columns)
            for r in rows:
                table.add_row(*r)
            table.display = True

        def _show_submit(self) -> None:
            self.query_one("#body", Static).display = False
            self.query_one("#body-widget", DataTable).display = False
            self.query_one("#submit-panel", Vertical).display = True

        # -- tab navigation + control routing --
        def on_button_pressed(self, event: Button.Pressed) -> None:
            tid = event.button.id
            # Control actions are confirm-guarded (ADR-008 §2.6.3)
            control = {
                "act-submit": self._act_submit,
                "act-authorize": self._act_authorize,
                "act-approve": self._act_approve,
                "act-execute": self._act_execute,
                "act-export": self._act_export,
            }
            if tid in control:
                self.push_screen(ConfirmModal(f"Confirm: {tid.replace('act-', '')}?", control[tid]))
                return
            if tid == "tab-overview":
                self._show_text(overview_view(self._runner))
                self._set_detail("Tabs below. Submit/Authorize/Approve/Execute are confirm-guarded.")
            elif tid == "tab-identity":
                self._show_text(node_view(self._data_dir))
                self._set_detail("Read-only. Self-signature verified by `verify`.")
            elif tid == "tab-capability":
                self._show_text(capability_view(self._data_dir))
                self._set_detail("Read-only. Delegation set via `capability set`.")
            elif tid == "tab-policy":
                self._show_text(policy_view(self._data_dir))
                self._set_detail("Read-only. Policy set via `policy set`.")
            elif tid == "tab-workloads":
                self._show_workloads()
            elif tid == "tab-evidence":
                self._show_evidence()
            elif tid == "tab-audit":
                self._show_audit()
            elif tid == "tab-verify":
                self._show_text(verify_view(self._runner))
                self._set_detail("Live chain integrity. Tamper with evidence.jsonl to see it flip.")
            elif tid == "tab-submit":
                self._show_submit()
            elif tid in ("confirm-yes", "confirm-no"):
                pass  # handled by modal

        def _set_detail(self, content: str) -> None:
            det = self.query_one("#detail", Container)
            det.remove_children()
            det.mount(Static(content))

        # -- read views --
        def _show_workloads(self) -> None:
            rows = workloads_rows(self._runner)
            if not rows:
                self._show_text("(no workloads — use Submit tab)")
                self._set_detail("")
                return
            self._show_table(rows, ("id", "kind", "state"))
            self._set_detail("Select row → Authorize / Approve / Execute (confirm-guarded).")

        def _show_evidence(self) -> None:
            rows = evidence_rows(self._runner)
            if not rows:
                self._show_text("(no evidence — run a workload)")
                self._set_detail("")
                return
            self._show_table(rows, ("id", "workload_id", "artifact_hash", "metering"))
            self._set_detail("Hash-chained, signed evidence.")

        def _show_audit(self) -> None:
            rows = audit_rows(self._runner)
            if not rows:
                self._show_text("(no audit records)")
                self._set_detail("")
                return
            self._show_table(rows, ("id", "workload_id", "outcome", "created_at"))
            self._set_detail("Audit trail (settled / failed / denied).")

        # -- control actions (callers of ui.actions) --
        def _act_submit(self) -> None:
            from ui.actions import submit_inline

            ta = self.query_one("#code-input", TextArea)
            wl = submit_inline(self._runner, ta.text, time_limit_s=10)
            self._last_wid = wl["id"]
            self._set_detail(f"Submitted {wl['id']}. Now Authorize → Approve → Execute.")
            self._show_submit()

        def _act_authorize(self) -> None:
            from ui.actions import authorize

            wid = self._last_wid
            if not wid:
                self._set_detail("No workload to authorize.")
                return
            auth = authorize(self._runner, wid)
            self._set_detail(f"Authorization: {auth['decision']} ({auth['id']}). Next: Approve → Execute.")
            self._show_submit()

        def _act_approve(self) -> None:
            from ui.actions import approve

            wid = self._last_wid
            if not wid:
                self._set_detail("No workload to approve.")
                return
            new_auth = approve(self._runner, wid)
            self._set_detail(f"Approved {new_auth['id']} — execution authority released.")
            self._show_submit()

        def _act_execute(self) -> None:
            from ui.actions import execute

            wid = self._last_wid
            if not wid:
                self._set_detail("No workload to execute.")
                return
            execution, evidence = execute(self._runner, wid)
            self._set_detail(f"Executed {execution['id']} → evidence {evidence['id']} (status {execution['status']})")
            self._show_evidence()

        def _act_export(self) -> None:
            from ui.actions import export_bundle

            bdir = self._data_dir / "export-bundle"
            export_bundle(self._runner, bdir)
            self._set_detail(f"Exported bundle → {bdir}")

        def action_refresh(self) -> None:
            self._show_text(overview_view(self._runner))
            self._set_detail("Refreshed.")

    return RTCApp(data_dir)


def run_ui(data_dir: pathlib.Path) -> None:
    """Launch the TUI. Raises ImportError if `textual` is not installed (caller
    — ``cmd_ui`` — converts that to a clear install hint)."""
    build_app(data_dir).run()
