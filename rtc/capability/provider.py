"""Capability provider — declared/measured/delegated.

Phase 1: declared from host (psutil optional), measured is stub (absent),
delegation is explicit file.

Files:
  <data_dir>/capability.json — signed Capability object (required to run)
  <data_dir>/delegation.json — optional owner delegation config (before signing)

Delegation config JSON:
  {cpu_cores, memory_mb, accelerator_share, max_concurrent_jobs, allowed_runtimes, network}
If absent, delegation is zeros/empty (nothing schedulable) — least privilege.
"""

from __future__ import annotations

import datetime
import json
import pathlib
import platform

from rtc.protocol.validate import validate

try:
    import psutil  # type: ignore

    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _detect_declared() -> dict:
    cpu_cores = 1
    mem_total = 1024
    mem_avail = 512
    arch = "x86_64"
    # arch mapping
    m = platform.machine().lower()
    if "arm" in m or "aarch64" in m:
        arch = "arm64"
    elif "x86_64" in m or "amd64" in m:
        arch = "x86_64"
    else:
        arch = "other"  # type: ignore[assignment]
    if _HAS_PSUTIL:
        try:
            cpu_cores = psutil.cpu_count(logical=False) or psutil.cpu_count() or 1
            vm = psutil.virtual_memory()
            mem_total = int(vm.total / (1024 * 1024))
            mem_avail = int(vm.available / (1024 * 1024))
        except Exception:
            pass
    else:
        try:
            import os

            cpu_cores = os.cpu_count() or 1
        except Exception:
            pass
    return {
        "cpu": {"cores": int(cpu_cores), "arch": arch, "features": []},
        "memory": {"total_mb": int(mem_total), "available_mb": int(mem_avail)},
        "accelerators": [],
        "storage": {"available_mb": 10240},
        "network": {"egress_allowed": False},
    }


class CapabilityProvider:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = pathlib.Path(data_dir)
        self.cap_path = self.data_dir / "capability.json"
        self.delegation_path = self.data_dir / "delegation.json"

    def get_delegation(self) -> dict:
        """Load delegation config or default to least-privilege (all zeros)."""
        if self.delegation_path.exists():
            d = json.loads(self.delegation_path.read_text())
            # validate shape loosely
            return {
                "cpu_cores": int(d.get("cpu_cores", 0)),
                "memory_mb": int(d.get("memory_mb", 0)),
                "accelerator_share": float(d.get("accelerator_share", 0)),
                "max_concurrent_jobs": int(d.get("max_concurrent_jobs", 1)),
                "allowed_runtimes": list(d.get("allowed_runtimes", [])),
                "network": d.get("network", "none"),
            }
        # default: nothing delegated → not schedulable (least privilege)
        return {
            "cpu_cores": 0,
            "memory_mb": 0,
            "accelerator_share": 0,
            "max_concurrent_jobs": 1,
            "allowed_runtimes": [],
            "network": "none",
        }

    def set_delegation(self, delegation: dict) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.delegation_path.write_text(json.dumps(delegation, indent=2) + "\n")

    def build(self, node_id: str, private_key: bytes) -> dict:
        """Build, sign, and persist capability.json."""
        from rtc.protocol.signing import sign_object

        delegation = self.get_delegation()
        # expires in 24h
        expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)).isoformat().replace(
            "+00:00", "Z"
        )
        cap: dict = {
            "protocol_version": "rtc/v0",
            "node_id": node_id,
            "declared": _detect_declared(),
            "delegation": delegation,
            "trust_level": "unverified",
            "expires_at": expires,
        }
        # measured absent in Phase 1 (stub)
        cap["signature"] = sign_object(cap, private_key)
        validate(cap, "capability")
        self.cap_path.write_text(json.dumps(cap, indent=2) + "\n")
        return cap

    def load(self) -> dict:
        if not self.cap_path.exists():
            raise FileNotFoundError(f"no capability.json in {self.data_dir}")
        cap = json.loads(self.cap_path.read_text())
        validate(cap, "capability")
        return cap
