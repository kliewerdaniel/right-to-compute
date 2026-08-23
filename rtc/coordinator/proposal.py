"""Coordinator-side proposal creation — signed DispatchProposal.

This is the only Coordinator-owned code in this slice: turning a Workload + target node
into a bound, signed DispatchProposal. No scheduling, no transport.

Node-side verification is in rtc.node.dispatch.validate_dispatch (the mechanical check).
"""

from __future__ import annotations

import datetime
from typing import Any

from rtc.protocol.ids import generate_ulid
from rtc.protocol.hashing import hash_bytes
from rtc.protocol.canonical import canonical_json
from rtc.protocol.signing import sign_object, encode_public_key
from rtc.protocol.validate import validate


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def workload_hash(workload: dict) -> str:
    return hash_bytes(canonical_json(workload), "sha256")


def make_dispatch_proposal(
    workload: dict,
    target_node_id: str,
    coordinator_private_key: bytes,
    coordinator_public_key_str: str,
    requested_capabilities: dict,
    expires_at: str | None = None,
    created_at: str | None = None,
    proposal_id: str | None = None,
) -> dict:
    """Create and sign a DispatchProposal.

    Binding per ADR-004 §3.1: protocol_version, id, workload_id, workload_hash,
    target_node_id, coordinator_public_key, requested_capabilities, expires_at, created_at, signature.
    """
    wh = workload_hash(workload)
    if expires_at is None:
        expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    if created_at is None:
        created_at = _utc_now()
    if proposal_id is None:
        proposal_id = generate_ulid()
    proposal: dict[str, Any] = {
        "protocol_version": "rtc/v0",
        "id": proposal_id,
        "workload_id": workload["id"],
        "workload_hash": wh,
        "target_node_id": target_node_id,
        "coordinator_public_key": coordinator_public_key_str,
        "requested_capabilities": dict(requested_capabilities),
        "expires_at": expires_at,
        "created_at": created_at,
    }
    proposal["signature"] = sign_object(proposal, coordinator_private_key)
    validate(proposal, "dispatch_proposal")
    return proposal
