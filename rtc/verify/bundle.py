"""Independent bundle verification — requires only exported public material.

Verifies without private key:
- node.json self-signature
- workload schema (if present)
- authorization signatures (if present)
- execution schema (if present)
- evidence hash chain + signatures (against node public key)
- audit hash chain + signatures
- linkage: workload_id/authorization_id/execution_id consistency
"""

from __future__ import annotations

import json
import pathlib

from rtc.protocol.canonical import canonical_json
from rtc.protocol.hashing import sha256_hex
from rtc.protocol.signing import decode_public_key, decode_signature, verify_message
from rtc.protocol.validate import validate


def verify_bundle(bundle_dir: pathlib.Path) -> list[str]:
    bundle_dir = pathlib.Path(bundle_dir)
    errors: list[str] = []
    node_path = bundle_dir / "node.json"
    if not node_path.exists():
        return ["bundle missing node.json"]
    node = json.loads(node_path.read_text())
    try:
        validate(node, "node")
    except Exception as e:
        errors.append(f"node.json schema: {e}")
    # verify self-signature
    try:
        pub = node.get("public_key", "")
        tmp = dict(node)
        sig = tmp.pop("signature", None)
        if not sig:
            errors.append("node.json missing signature")
        else:
            # signing payload is canonical without signature
            payload = canonical_json(tmp)
            if not _verify_sig(payload, sig, pub):
                errors.append("node.json signature invalid")
    except Exception as e:
        errors.append(f"node.json signature error: {e}")

    pub_str = node.get("public_key", "")

    # optional: workloads
    workloads_dir = bundle_dir / "workloads"
    workload_ids: set[str] = set()
    if workloads_dir.exists():
        for p in workloads_dir.glob("*.json"):
            try:
                wl = json.loads(p.read_text())
                validate(wl, "workload")
                workload_ids.add(wl["id"])
            except Exception as e:
                errors.append(f"workloads/{p.name}: {e}")

    # authorizations (optional)
    auth_dir = bundle_dir / "authorizations"
    auth_ids: set[str] = set()
    if auth_dir.exists():
        for p in auth_dir.glob("*.json"):
            if p.name.startswith("by_workload_"):
                continue
            try:
                a = json.loads(p.read_text())
                validate(a, "authorization")
                # verify signature against node key
                tmp = dict(a)
                sig = tmp.pop("signature", None)
                if sig and not _verify_sig(canonical_json(tmp), sig, pub_str):
                    errors.append(f"authorizations/{p.name}: signature invalid")
                auth_ids.add(a["id"])
            except Exception as e:
                errors.append(f"authorizations/{p.name}: {e}")

    # executions
    exec_dir = bundle_dir / "executions"
    exec_ids: set[str] = set()
    if exec_dir.exists():
        for p in exec_dir.glob("*.json"):
            try:
                ex = json.loads(p.read_text())
                validate(ex, "execution")
                exec_ids.add(ex["id"])
            except Exception as e:
                errors.append(f"executions/{p.name}: {e}")

    # evidence chain
    ev_path = bundle_dir / "evidence.jsonl"
    if ev_path.exists():
        lines = [l for l in ev_path.read_text().splitlines() if l.strip()]
        prev = "0" * 64
        for i, line in enumerate(lines):
            try:
                ev = json.loads(line)
                validate(ev, "evidence")
                # hash
                tmp = dict(ev)
                sig = tmp.pop("signature")
                h = tmp.pop("hash")
                calc = sha256_hex(canonical_json(tmp))
                if calc != h:
                    errors.append(f"evidence.jsonl[{i}]: hash mismatch calc {calc} != {h}")
                if ev.get("prev_hash") != prev:
                    errors.append(f"evidence.jsonl[{i}]: prev_hash {ev.get('prev_hash')} != expected {prev}")
                prev = h
                # signature over hash bytes
                if not _verify_sig(bytes.fromhex(h), sig, pub_str):
                    errors.append(f"evidence.jsonl[{i}]: signature invalid")
                # linkage
                if ev.get("workload_id") not in workload_ids and workload_ids:
                    errors.append(f"evidence.jsonl[{i}]: workload_id not found in bundle")
                if ev.get("authorization_id") not in auth_ids and auth_ids:
                    errors.append(f"evidence.jsonl[{i}]: authorization_id not found")
                if ev.get("execution_id") not in exec_ids and exec_ids:
                    errors.append(f"evidence.jsonl[{i}]: execution_id not found")
            except Exception as e:
                errors.append(f"evidence.jsonl[{i}]: {e}")

    # audit chain
    audit_path = bundle_dir / "audit.jsonl"
    if audit_path.exists():
        lines = [l for l in audit_path.read_text().splitlines() if l.strip()]
        prev = "0" * 64
        for i, line in enumerate(lines):
            try:
                ar = json.loads(line)
                validate(ar, "audit_record")
                tmp = dict(ar)
                sig = tmp.pop("signature")
                h = tmp.pop("hash")
                calc = sha256_hex(canonical_json(tmp))
                if calc != h:
                    errors.append(f"audit.jsonl[{i}]: hash mismatch calc {calc} != {h}")
                if ar.get("prev_hash") != prev:
                    errors.append(f"audit.jsonl[{i}]: prev_hash {ar.get('prev_hash')} != expected {prev}")
                prev = h
                if not _verify_sig(bytes.fromhex(h), sig, pub_str):
                    errors.append(f"audit.jsonl[{i}]: signature invalid")
            except Exception as e:
                errors.append(f"audit.jsonl[{i}]: {e}")

    # ensure at least evidence/audit chains are non-empty if any workload was submitted?
    return errors


def _verify_sig(payload: bytes, sig_str: str, pub_str: str) -> bool:
    try:
        pub = decode_public_key(pub_str)
        sig = decode_signature(sig_str)
        return verify_message(payload, sig, pub)
    except Exception:
        return False
