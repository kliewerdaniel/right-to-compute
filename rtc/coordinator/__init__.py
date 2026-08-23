"""Coordinator and Federation protocol traits — ADR-004 §9 seam.

No networking, no HTTP, no scheduling logic. These are Protocol types that
future transports (HTTP, gRPC, libp2p) will implement. The node's
validate_dispatch() does not depend on any Coordinator implementation;
it only needs the signed DispatchProposal dict.

`Coordinator` inequality: `Coordinator.propose != Node.authorize`.
"""

from __future__ import annotations

import datetime
import pathlib
from typing import Protocol, runtime_checkable


@runtime_checkable
class Coordinator(Protocol):
    """Untrusted proposal layer — discovery, indexing, scheduling proposals, dispatch."""

    def register_node(self, node: dict, capability: dict) -> None:
        """Voluntary registration: node announces Node + Capability (with delegation)."""
        ...

    def heartbeat(self, node_id: str, capability: dict) -> None:
        """Liveness + capability freshness (re-sign with updated expires_at)."""
        ...

    def submit_workload(self, workload: dict) -> str:
        """Author submits workload; returns workload_id (content-addressed)."""
        ...

    def schedule(self, workload: dict) -> list[dict]:
        """Rank candidates for workload against indexed delegation (advisory only). Returns list of candidate node_ids / DispatchProposal dicts."""
        ...

    def dispatch(self, workload: dict, node_id: str) -> dict:
        """Create a signed DispatchProposal binding workload to node_id for consideration."""
        ...


@runtime_checkable
class Federation(Protocol):
    """Seam for multiple coordinators (v0: single reference coordinator). No P2P in v0."""

    def discover_coordinators(self) -> list[dict]:
        """Enumerate known coordinators (coordinator_id / public_key, endpoint)."""
        ...

    def announce(self, coordinator: dict) -> None:
        """Announce presence to federation."""
        ...

    def sync_registry(self, since: datetime.datetime) -> list[dict]:
        """Eventual-consistency pull of signed Node/Capability bundles since timestamp."""
        ...


__all__ = ["Coordinator", "Federation"]
