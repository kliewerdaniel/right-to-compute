"""Node workload lifecycle — REQUEST → AUDIT.

Handles: submit → authorize → approve → execute → evidence → audit

Files in <data_dir>:
  workloads/<id>.json
  authorizations/<id>.json
  executions/<id>.json
  evidence.jsonl / audit.jsonl / ledger.db  via Ledger
  artifacts/  (content-addressed copies for inline workloads)
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import pathlib

from rtc.protocol.canonical import canonical_json
from rtc.protocol.hashing import hash_bytes, sha256_hex
from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import sign_object, decode_public_key, decode_signature, verify_object
from rtc.protocol.validate import validate

from rtc.node.identity import NodeIdentity
from rtc.ledger.ledger import Ledger, GENESIS_HASH
from rtc.capability.provider import CapabilityProvider
from rtc.policy.engine import PolicyEngine
from rtc.sandbox.subprocess import Sandbox, SubprocessSandbox
from rtc.sandbox.container import ContainerSandbox
from rtc.sandbox.inference import InferenceSandbox


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class WorkloadRunner:
    def __init__(self, data_dir: pathlib.Path, config: dict | None = None):
        self.data_dir = pathlib.Path(data_dir)
        self.config = config or {}
        self.identity = NodeIdentity(self.data_dir)
        self.ledger = Ledger(self.data_dir)
        self.cap_provider = CapabilityProvider(self.data_dir)
        self.policy = PolicyEngine(self.data_dir)
        self.sandbox = SubprocessSandbox()
        self._container = None
        self._inference = None

    def sandbox_for(self, workload: dict) -> Sandbox:
        """Select the sandbox backend for a workload (ADR-006 / ADR-007).

        - kind == 'container'  -> isolated ContainerSandbox (fail-closed if runtime missing)
        - kind == 'ollama_inference' -> InferenceSandbox (node-local model backend)
        - kind == 'python_function':
            - isolated when config['python_function_isolated'] is True -> ContainerSandbox
            - otherwise the dev SubprocessSandbox (Phase 1 path)
        Returns the chosen Sandbox instance.
        """
        kind = workload.get("kind")
        if kind == "container":
            if self._container is None:
                self._container = ContainerSandbox()
            return self._container
        if kind == "ollama_inference":
            if self._inference is None:
                self._inference = InferenceSandbox(self.config)
            return self._inference
        if kind == "python_function" and self.config.get("python_function_isolated"):
            if self._container is None:
                self._container = ContainerSandbox()
            return self._container
        return self.sandbox

    # ------------------------------------------------------------------ #
    # Intake
    # ------------------------------------------------------------------ #

    def submit(self, workload_path: pathlib.Path | dict) -> dict:
        """Content-address and persist workload.

        Accepts path to JSON file or dict. Computes artifact hash if missing,
        validates schema, writes to workloads/<id>.json, returns workload.
        """
        if isinstance(workload_path, dict):
            wl = dict(workload_path)
        else:
            wl = json.loads(pathlib.Path(workload_path).read_text())
        # If artifact inline_b64 present, compute hash if placeholder
        artifact = wl.get("artifact", {})
        if artifact.get("kind") == "inline" and artifact.get("inline_b64"):
            raw = base64.b64decode(artifact["inline_b64"])
            # default algo sha256
            algo = "sha256"
            # if hash missing or is placeholder, compute
            h = artifact.get("hash", "")
            if not h or h.startswith("sha256:0"):
                wl["artifact"]["hash"] = hash_bytes(raw, algo)
        # validate
        validate(wl, "workload")
        # persist
        wd = self.data_dir / "workloads"
        wd.mkdir(parents=True, exist_ok=True)
        out = wd / f"{wl['id']}.json"
        if out.exists():
            raise FileExistsError(f"workload {wl['id']} already exists")
        out.write_text(json.dumps(wl, indent=2) + "\n")
        # Also record workload creation in audit? No — audit appended after authorization/execution
        return wl

    def get_workload(self, workload_id: str) -> dict:
        p = self.data_dir / "workloads" / f"{workload_id}.json"
        if not p.exists():
            raise FileNotFoundError(f"no workload {workload_id}")
        return json.loads(p.read_text())

    # ------------------------------------------------------------------ #
    # Inline workload construction (shared by CLI + UI — single source of truth)
    # ------------------------------------------------------------------ #

    def build_inline_workload(
        self,
        code: str,
        *,
        kind: str = "python_function",
        time_limit_s: int = 30,
        max_cost_credits: int = 0,
        network: str = "none",
        model: str | None = None,
        declare_output_name: str = "result",
        declare_output_kind: str = "json",
        verification_strategies: list[str] | None = None,
        verification_quorum: str = "all_equal",
    ) -> dict:
        """Construct a valid inline-artifact workload envelope.

        Used by both `cli/main.py` and the TUI so there is exactly one builder and
        submitted evidence is indistinguishable across frontends (ADR-008 §2.6.1).
        The workload is NOT persisted here — pass the result to `submit()`.
        """
        raw = code.encode("utf-8")
        artifact_hash = hash_bytes(raw, "sha256")
        b64 = base64.b64encode(raw).decode("ascii")
        wl: dict = {
            "protocol_version": "rtc/v0",
            "id": generate_ulid(),
            "author_public_key": self.identity.load()["public_key"],
            "kind": kind,
            "requirements": {
                "time_limit_s": time_limit_s,
                "max_cost_credits": max_cost_credits,
                "network": network,
            },
            "artifact": {"kind": "inline", "hash": artifact_hash, "inline_b64": b64},
            "outputs": {"required": [{"name": declare_output_name, "kind": declare_output_kind}]},
            "verification": {
                "strategies": verification_strategies or ["deterministic"],
                "quorum": verification_quorum,
            },
            "created_at": _utc_now(),
        }
        if kind == "ollama_inference" and model:
            wl["requirements"]["model"] = model
        return wl

    # ------------------------------------------------------------------ #
    # Authorization
    # ------------------------------------------------------------------ #

    def authorize(self, workload_id: str) -> dict:
        """Evaluate policy and write authorizations/<auth_id>.json."""
        wl = self.get_workload(workload_id)
        node = self.identity.load()
        delegation = self.cap_provider.get_delegation()
        auth = self.policy.make_authorization(wl, node["id"], self.identity.get_private_key(), delegation)
        # persist
        ad = self.data_dir / "authorizations"
        ad.mkdir(parents=True, exist_ok=True)
        # one auth per workload — but allow multiple if re-authorized
        (ad / f"{auth['id']}.json").write_text(json.dumps(auth, indent=2) + "\n")
        # also index by workload
        (ad / f"by_workload_{workload_id}.json").write_text(json.dumps(auth, indent=2) + "\n")
        # if denied or human_approval_required → append audit with that outcome
        if auth["decision"] in ("denied", "human_approval_required"):
            # Don't append audit yet for human_approval; audit after resolution
            if auth["decision"] == "denied":
                self._append_audit_for(workload_id, auth, None, None, outcome="denied")
        return auth

    def get_authorization(self, workload_id: str) -> dict:
        p = self.data_dir / "authorizations" / f"by_workload_{workload_id}.json"
        if not p.exists():
            # try any
            candidates = list((self.data_dir / "authorizations").glob("*.json"))
            for c in candidates:
                if c.name.startswith("by_workload_"):
                    continue
                try:
                    a = json.loads(c.read_text())
                    if a.get("workload_id") == workload_id:
                        return a
                except Exception:
                    continue
            raise FileNotFoundError(f"no authorization for workload {workload_id}")
        return json.loads(p.read_text())

    def approve(self, workload_id: str) -> dict:
        wl = self.get_workload(workload_id)
        auth = self.get_authorization(workload_id)
        delegation = self.cap_provider.get_delegation()
        new_auth = self.policy.approve(auth, self.identity.get_private_key(), delegation, wl)
        # overwrite both files
        ad = self.data_dir / "authorizations"
        (ad / f"{new_auth['id']}.json").write_text(json.dumps(new_auth, indent=2) + "\n")
        (ad / f"by_workload_{workload_id}.json").write_text(json.dumps(new_auth, indent=2) + "\n")
        return new_auth

    # ------------------------------------------------------------------ #
    # Execution + evidence + audit
    # ------------------------------------------------------------------ #

    def execute(self, workload_id: str) -> tuple[dict, dict]:
        """Execute workload if authorized (granted). Returns (execution, evidence)."""
        wl = self.get_workload(workload_id)
        auth = self.get_authorization(workload_id)
        if auth["decision"] != "granted":
            raise PermissionError(f"workload {workload_id} not granted: {auth['decision']}")
        # check expiry
        # (simple string compare — ISO8601 Z is sortable)
        # Validate signature freshness: require not expired
        import datetime as _dt

        exp = _dt.datetime.fromisoformat(auth["expires_at"].replace("Z", "+00:00"))
        now = _dt.datetime.now(_dt.timezone.utc)
        if now > exp:
            raise PermissionError(f"authorization {auth['id']} expired at {auth['expires_at']}")
        granted = auth.get("granted_capabilities", {})
        node = self.identity.load()

        # Build execution
        exec_id = generate_ulid()
        started = _utc_now()
        # run via sandbox selected by workload kind + node config (ADR-006)
        sb = self.sandbox_for(wl)
        result = sb.run(wl, granted, self.data_dir)
        finished = _utc_now()
        execution: dict = {
            "protocol_version": "rtc/v0",
            "id": exec_id,
            "workload_id": workload_id,
            "node_id": node["id"],
            "authorization_id": auth["id"],
            "started_at": started,
            "status": result.status,
            "sandbox": {"kind": sb.kind},
            "metering": result.metering,
        }
        if finished:
            execution["finished_at"] = finished
        execution["exit_code"] = result.exit_code
        if result.output_hashes:
            execution["output_hashes"] = result.output_hashes
        if result.error:
            execution["error"] = result.error[:4000]
        validate(execution, "execution")
        # persist execution
        ed = self.data_dir / "executions"
        ed.mkdir(parents=True, exist_ok=True)
        (ed / f"{exec_id}.json").write_text(json.dumps(execution, indent=2) + "\n")

        # Build evidence (only on succeeded? Spec: evidence even for failed? For Phase 1, evidence on all terminal executions)
        evidence = self._build_evidence(wl, node, auth, execution, result)
        self.ledger.append_evidence(evidence)

        # Audit
        outcome = "settled" if result.status == "succeeded" else "failed"
        audit = self._append_audit_for(workload_id, auth, execution, evidence, outcome=outcome)
        return execution, evidence

    def _build_evidence(self, workload: dict, node: dict, auth: dict, execution: dict, result) -> dict:
        from rtc.protocol.signing import sign_message as _sign
        from rtc.protocol.signing import encode_signature

        prev = self.ledger.last_evidence_hash()
        eid = generate_ulid()
        # input hashes: from workload.inputs[].hash
        input_hashes = [i["hash"] for i in workload.get("inputs", [])]
        evidence_no_sig: dict = {
            "protocol_version": "rtc/v0",
            "id": eid,
            "prev_hash": prev,
            "workload_id": workload["id"],
            "node_id": node["id"],
            "authorization_id": auth["id"],
            "execution_id": execution["id"],
            "artifact_hash": workload["artifact"]["hash"],
            "input_hashes": input_hashes,
            "output_hashes": result.output_hashes,
            "metering": result.metering,
            "created_at": _utc_now(),
        }
        # hash = sha256(canonical(no hash/sig))
        h = sha256_hex(canonical_json(evidence_no_sig))
        evidence_no_sig["hash"] = h
        # sign hash bytes
        sig_bytes = _sign(bytes.fromhex(h), self.identity.get_private_key())
        evidence_no_sig["signature"] = encode_signature(sig_bytes)
        validate(evidence_no_sig, "evidence")
        return evidence_no_sig

    def _append_audit_for(
        self, workload_id: str, auth: dict, execution: dict | None, evidence: dict | None, outcome: str
    ) -> dict:
        from rtc.protocol.signing import sign_message as _sign, encode_signature

        prev = self.ledger.last_audit_hash()
        aid = generate_ulid()
        node = None
        try:
            node = self.identity.load()
        except Exception:
            pass
        audit_no_sig: dict = {
            "protocol_version": "rtc/v0",
            "id": aid,
            "workload_id": workload_id,
            "prev_hash": prev,
            "created_at": _utc_now(),
            "outcome": outcome,
        }
        if node:
            audit_no_sig["node_id"] = node["id"]
        audit_no_sig["authorization_id"] = auth["id"]
        if evidence:
            audit_no_sig["evidence_id"] = evidence["id"]
        if execution:
            # verification_id absent in Phase 1
            pass
        h = sha256_hex(canonical_json(audit_no_sig))
        audit_no_sig["hash"] = h
        sig_bytes = _sign(bytes.fromhex(h), self.identity.get_private_key())
        audit_no_sig["signature"] = encode_signature(sig_bytes)
        validate(audit_no_sig, "audit_record")
        self.ledger.append_audit(audit_no_sig)
        return audit_no_sig

    # ------------------------------------------------------------------ #
    # Export
    # ------------------------------------------------------------------ #

    def export_bundle(self, bundle_dir: pathlib.Path) -> pathlib.Path:
        node = self.identity.load()
        bundle_dir = pathlib.Path(bundle_dir)
        self.ledger.export_bundle(bundle_dir, node)
        # also export workloads and authorizations for audit reconstruction
        import shutil

        for sub in ("workloads", "authorizations", "executions"):
            src = self.data_dir / sub
            if src.exists():
                shutil.copytree(src, bundle_dir / sub, dirs_exist_ok=True)
        return bundle_dir
