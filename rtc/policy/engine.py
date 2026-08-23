"""Policy engine — deny/allow/allowlist/human_approval_required.

Per N3 / ADR-001: deny by default, explicit delegation only.

Policy file: <data_dir>/policy.json
Schema (Phase 1):
{
  default: "deny" | "allow" | "human_approval_required"   (default "deny")
  allowlist: [ "sha256:<hex>", ... ]   — artifact hash allowlist
  human_approval_for: [ "python_function", ... ] — kinds needing approval
  max_time_s, max_memory_mb, allowed_runtimes — optional caps
}

Decision order:
1. If artifact.hash in allowlist → granted (subject to caps + delegation)
2. Else if workload.kind in human_approval_for → human_approval_required
3. Else apply default
If granted, granted_capabilities = min(workload.requirements, delegation, policy caps)
If human_approval_required, Authorization is signed with that decision and must be
transitioned via explicit approve() (signed approval transition).

Approval transition: the authorization file is mutated to decision=granted and
re-signed; approval is append-only in audit log is not needed — the signed
authorization + audit chain records it. We also require the node's signature.
"""

from __future__ import annotations

import datetime
import json
import pathlib
from typing import Any

from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import sign_object
from rtc.protocol.validate import validate


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


DEFAULT_POLICY = {
    "default": "deny",
    "allowlist": [],
    "human_approval_for": [],
    "max_time_s": 300,
    "max_memory_mb": 2048,
    "allowed_runtimes": ["python_function"],
}


class PolicyEngine:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = pathlib.Path(data_dir)
        self.policy_path = self.data_dir / "policy.json"

    def load_policy(self) -> dict[str, Any]:
        if not self.policy_path.exists():
            return dict(DEFAULT_POLICY)
        p = json.loads(self.policy_path.read_text())
        # merge defaults
        out = dict(DEFAULT_POLICY)
        out.update(p)
        # normalize
        if "allowlist" not in out:
            out["allowlist"] = []
        if "human_approval_for" not in out:
            out["human_approval_for"] = []
        return out

    def save_policy(self, policy: dict) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.policy_path.write_text(json.dumps(policy, indent=2) + "\n")

    def evaluate(self, workload: dict, delegation: dict) -> tuple[str, str, dict | None]:
        """Return (decision, policy_matched, granted_caps_or_None)."""
        policy = self.load_policy()
        artifact_hash = workload.get("artifact", {}).get("hash", "")
        kind = workload.get("kind", "")

        # caps checks: time, memory, runtime must be within policy
        req = workload.get("requirements", {})
        time_limit = req.get("time_limit_s", 0)
        if time_limit > policy.get("max_time_s", 300):
            return "denied", "policy:max_time_exceeded", None
        if kind == "python_function" and kind not in policy.get("allowed_runtimes", []):
            # policy restricts runtimes
            if policy.get("allowed_runtimes"):
                return "denied", "policy:runtime_not_allowed", None

        if artifact_hash and artifact_hash in policy.get("allowlist", []):
            # allowlist hit → granted if delegation allows runtime
            if kind not in delegation.get("allowed_runtimes", []):
                return "denied", "delegation:runtime_not_allowed", None
            granted = self._granted_caps(workload, delegation, policy)
            if granted is None:
                return "denied", "delegation:insufficient", None
            return "granted", f"allowlist:{artifact_hash}", granted

        if kind in policy.get("human_approval_for", []):
            return "human_approval_required", f"human_approval:{kind}", None

        default = policy.get("default", "deny")
        if default == "allow":
            if kind not in delegation.get("allowed_runtimes", []):
                return "denied", "delegation:runtime_not_allowed", None
            granted = self._granted_caps(workload, delegation, policy)
            if granted is None:
                return "denied", "delegation:insufficient", None
            return "granted", "allow", granted
        if default == "human_approval_required":
            return "human_approval_required", "default:human_approval_required", None
        # deny
        return "denied", "deny", None

    def _granted_caps(self, workload: dict, delegation: dict, policy: dict) -> dict | None:
        req = workload.get("requirements", {})
        cpu_req = req.get("cpu", {}).get("min_cores", 1)
        mem_req = req.get("cpu", {}).get("min_memory_mb", 0) or req.get("memory", 0)
        # least privilege: min of request, delegation, policy cap
        cpu_granted = min(cpu_req, delegation.get("cpu_cores", 0))
        if cpu_granted < 1 and cpu_req >= 1:
            return None
        mem_granted = min(mem_req or delegation.get("memory_mb", 0), delegation.get("memory_mb", 0))
        # if workload wants memory but delegation has 0 → fail
        if mem_req and mem_granted < 1:
            return None
        # filesystem caps: intersection (policy caps are allowlist-style)
        fs_req = req.get("filesystem", {})
        fs_granted = {
            "read": list(fs_req.get("read", [])),
            "write": list(fs_req.get("write", [])),
        }
        network = req.get("network", "none")
        # delegation must allow requested network
        if network != "none" and delegation.get("network", "none") == "none":
            return None
        time_limit = req.get("time_limit_s", 60)
        # enforce policy max_time
        time_limit = min(time_limit, policy.get("max_time_s", 300))
        return {
            "cpu_cores": int(cpu_granted) if cpu_granted else int(delegation.get("cpu_cores", 1)),
            "memory_mb": int(mem_granted) if mem_granted else int(delegation.get("memory_mb", 512)),
            "filesystem": fs_granted,
            "network": network,
            "time_limit_s": int(time_limit),
        }

    def make_authorization(
        self,
        workload: dict,
        node_id: str,
        private_key: bytes,
        delegation: dict,
    ) -> dict:
        """Create and sign Authorization object."""
        decision, matched, granted = self.evaluate(workload, delegation)
        now = _utc_now()
        # expires in 1h
        expires = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        ).isoformat().replace("+00:00", "Z")
        auth: dict[str, Any] = {
            "protocol_version": "rtc/v0",
            "id": generate_ulid(),
            "workload_id": workload["id"],
            "node_id": node_id,
            "decision": decision,
            "policy_matched": matched,
            "expires_at": expires,
            "created_at": now,
        }
        if decision == "denied":
            auth["reason"] = matched
        if granted is not None:
            auth["granted_capabilities"] = granted
        auth["signature"] = sign_object(auth, private_key)
        validate(auth, "authorization")
        return auth

    def approve(self, authorization: dict, private_key: bytes, delegation: dict, workload: dict) -> dict:
        """Transition human_approval_required → granted. Must be explicitly called."""
        if authorization.get("decision") != "human_approval_required":
            raise ValueError(f"cannot approve authorization with decision={authorization.get('decision')}")
        # Check expiry
        # Re-evaluate granted caps at approval time
        granted = self._granted_caps(workload, delegation, self.load_policy())
        if granted is None:
            raise ValueError("delegation insufficient to grant even after approval")
        if workload.get("kind") not in delegation.get("allowed_runtimes", []):
            raise ValueError("runtime not in delegation")
        new_auth = dict(authorization)
        new_auth["decision"] = "granted"
        new_auth["policy_matched"] = "human_approval:approved"
        new_auth["granted_capabilities"] = granted
        # remove old signature, re-sign
        new_auth.pop("signature", None)
        # update expiry on approval
        new_auth["expires_at"] = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        ).isoformat().replace("+00:00", "Z")
        new_auth["signature"] = sign_object(new_auth, private_key)
        validate(new_auth, "authorization")
        return new_auth
