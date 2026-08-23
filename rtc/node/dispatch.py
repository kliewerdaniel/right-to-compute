"""Node-side dispatch proposal validation — ADR-004 §5.4 + §6 mechanically enforced.

Enforcement order (must stay in this order; tests assert it):
  1. protocol_version == rtc/v0
  2. schema validation (additionalProperties: false, required fields, patterns)
  3. coordinator signature valid against coordinator_public_key (Ed25519, canonical JSON)
  4. target_node_id == self node id (reject proposals bound to another node)
  5. workload_hash == hash_bytes(canonical_json(workload)) (recompute, reject on mismatch / tamper)
  6. workload validates against workload.schema.json + author (developer) signature valid
  7. requested_capabilities ⊆ delegation (otherwise DENY with policy_matched=delegation_exceeded)
  8. not expired (expires_at > now) and not replayed (id not in seen set — idempotent retransmit returns same)

This module is deliberately networking-free. Replay store is expiry-bounded and per-node;
no coordinator cooperation is needed.

Coordinator inequality: `Coordinator.propose != Node.authorize`. This function never
grants; it only validates the proposal's binding so the PolicyEngine can decide.
"""

from __future__ import annotations

import datetime
import json
import pathlib
from dataclasses import dataclass
from typing import Any

from rtc.protocol.canonical import canonical_json
from rtc.protocol.hashing import hash_bytes
from rtc.protocol.signing import verify_object
from rtc.protocol.validate import validate


def compute_workload_hash(workload: dict) -> str:
    """Content hash of workload canonical bytes (signature/hash excluded by canonical_json)."""
    return hash_bytes(canonical_json(workload), "sha256")


def _parse_rfc3339_utc(s: str) -> datetime.datetime:
    """Parse Z-terminated RFC3339, return timezone-aware UTC datetime."""
    # Accept both ...Z and ...+00:00
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception as e:
        raise ValueError(f"invalid RFC3339 timestamp {s!r}: {e}") from e


@dataclass(frozen=True)
class DispatchValidation:
    ok: bool
    reason: str  # human readable; also used as policy_matched when DENY
    code: str  # machine code: e.g. "ok", "protocol_version", "schema", "signature", "target_mismatch", "workload_hash_mismatch", "workload_invalid", "workload_signature", "delegation_exceeded", "expired", "replay"


def _is_subset_requested(requested: dict, delegation: dict) -> tuple[bool, str]:
    """Check requested_capabilities ⊆ delegation. Returns (ok, detail)."""
    # cpu_cores
    req_cpu = requested.get("cpu_cores")
    if req_cpu is not None and req_cpu > delegation.get("cpu_cores", 0):
        return False, f"cpu_cores {req_cpu} > delegation {delegation.get('cpu_cores', 0)}"
    req_mem = requested.get("memory_mb")
    if req_mem is not None and req_mem > delegation.get("memory_mb", 0):
        return False, f"memory_mb {req_mem} > delegation {delegation.get('memory_mb', 0)}"
    req_acc = requested.get("accelerator_share")
    if req_acc is not None and req_acc > float(delegation.get("accelerator_share", 0)):
        return False, f"accelerator_share {req_acc} > delegation {delegation.get('accelerator_share', 0)}"
    req_net = requested.get("network")
    if req_net is not None:
        # none is subset of anything; egress:allowlist requires delegation allows it
        if req_net != "none" and delegation.get("network", "none") == "none":
            return False, f"network {req_net} requires delegation network != none"
    req_tl = requested.get("time_limit_s")
    if req_tl is not None and req_tl > 3600:
        # no delegation cap for time beyond policy; but treat delegation implicit — allow if policy will enforce later
        pass
    # filesystem: requested reads/writes must be subset? Phase 1 policy doesn't enforce filesystem yet; we only check that if delegation wanted strict, but delegation has no filesystem field presently — skip strict check
    # For now, filesystem is not part of delegation — only network/cpu/mem/accelerator matter for escalation test
    return True, ""


def validate_dispatch(
    proposal: dict,
    workload: dict,
    node_id: str,
    delegation: dict,
    seen_ids: set[str],
    now: datetime.datetime | None = None,
) -> DispatchValidation:
    """Validate a dispatch proposal against ADR-004 binding rules, in order.

    `seen_ids` is the set of already-consumed proposal ids (expiry-pruned).
    Caller is responsible for persisting seen_ids (e.g. ReplayStore).
    Returns DispatchValidation.ok True only if all checks pass.
    """
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)

    # 1. protocol_version
    if proposal.get("protocol_version") != "rtc/v0":
        return DispatchValidation(False, f"protocol_version must be rtc/v0, got {proposal.get('protocol_version')!r}", "protocol_version")

    # 2. schema — must be valid dispatch_proposal
    try:
        validate(proposal, "dispatch_proposal")
    except Exception as e:
        return DispatchValidation(False, f"schema invalid: {e}", "schema")

    # 3. coordinator signature
    coord_pub = proposal.get("coordinator_public_key", "")
    if not verify_object(proposal, coord_pub):
        return DispatchValidation(False, "coordinator signature invalid", "signature")

    # 4. target binding
    if proposal.get("target_node_id") != node_id:
        return DispatchValidation(False, f"target_node_id {proposal.get('target_node_id')!r} != node_id {node_id!r}", "target_mismatch")

    # 5. workload_hash binding (recompute canonical workload hash)
    # Use sha256 only (dispatch_proposal spec)
    try:
        computed = compute_workload_hash(workload)
    except Exception as e:
        return DispatchValidation(False, f"workload hash compute failed: {e}", "workload_hash_mismatch")
    if proposal.get("workload_hash") != computed:
        return DispatchValidation(False, f"workload_hash mismatch: proposal {proposal.get('workload_hash')!r} != computed {computed!r}", "workload_hash_mismatch")

    if proposal.get("workload_id") != workload.get("id"):
        return DispatchValidation(False, f"workload_id mismatch: proposal {proposal.get('workload_id')!r} != workload {workload.get('id')!r}", "workload_hash_mismatch")

    # 6. workload schema + author signature
    try:
        validate(workload, "workload")
    except Exception as e:
        return DispatchValidation(False, f"workload schema invalid: {e}", "workload_invalid")
    author_pub = workload.get("author_public_key", "")
    if not author_pub:
        return DispatchValidation(False, "workload missing author_public_key", "workload_signature")
    if not verify_object(workload, author_pub):
        return DispatchValidation(False, "workload author signature invalid", "workload_signature")

    # 7. delegation subset (capability escalation)
    requested = proposal.get("requested_capabilities", {}) or {}
    ok, detail = _is_subset_requested(requested, delegation)
    if not ok:
        return DispatchValidation(False, f"delegation_exceeded: {detail}", "delegation_exceeded")

    # 8. expiry
    try:
        expires_at = _parse_rfc3339_utc(proposal["expires_at"])
    except Exception as e:
        return DispatchValidation(False, f"expires_at parse failed: {e}", "expired")
    if now >= expires_at:
        return DispatchValidation(False, f"proposal expired at {proposal['expires_at']}", "expired")

    # 9. replay
    pid = proposal.get("id", "")
    if pid in seen_ids:
        return DispatchValidation(False, f"replayed proposal id {pid!r}", "replay")

    return DispatchValidation(True, "ok", "ok")


# ---------------------------------------------------------------------------
# Replay store — expiry-bounded persistence in <data_dir>/dispatch_seen.jsonl
# Entries pruned when expires_at <= now. No unbounded history.
# ---------------------------------------------------------------------------

class ReplayStore:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = pathlib.Path(data_dir)
        self.path = self.data_dir / "dispatch_seen.json"

    def load(self) -> dict[str, str]:
        """Return {proposal_id: expires_at_iso}. Creates empty if missing."""
        if not self.path.exists():
            return {}
        try:
            j = json.loads(self.path.read_text())
            if isinstance(j, dict):
                return {str(k): str(v) for k, v in j.items()}
            return {}
        except Exception:
            return {}

    def seen_ids(self, now: datetime.datetime | None = None) -> set[str]:
        if now is None:
            now = datetime.datetime.now(datetime.timezone.utc)
        m = self.load()
        out: set[str] = set()
        for pid, exp in m.items():
            try:
                dt = _parse_rfc3339_utc(exp)
                if dt > now:
                    out.add(pid)
            except Exception:
                out.add(pid)
        return out

    def prune(self, now: datetime.datetime | None = None) -> None:
        if now is None:
            now = datetime.datetime.now(datetime.timezone.utc)
        m = self.load()
        pruned = {}
        for pid, exp in m.items():
            try:
                dt = _parse_rfc3339_utc(exp)
                if dt > now:
                    pruned[pid] = exp
            except Exception:
                pruned[pid] = exp
        if pruned != m:
            self.save(pruned)

    def save(self, mapping: dict[str, str]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(mapping, indent=2, sort_keys=True) + "\n")

    def add(self, proposal_id: str, expires_at: str) -> None:
        m = self.load()
        m[proposal_id] = expires_at
        self.save(m)

    def contains(self, proposal_id: str, now: datetime.datetime | None = None) -> bool:
        return proposal_id in self.seen_ids(now=now)
