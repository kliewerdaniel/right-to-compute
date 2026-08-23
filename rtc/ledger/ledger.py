"""JSONL-authoritative evidence ledger with SQLite rebuildable projection.

Authority model (Phase 1):
  evidence.jsonl  ← authoritative, append-only, fsync before return
  audit.jsonl     ← authoritative, append-only
  ledger.db       ← rebuildable projection (WAL mode), derived from JSONL
  SQLite is NEVER the source of truth; JSONL is.

Hash chain:
  Evidence.prev_hash = previous Evidence.hash or 64 zeros for genesis
  Evidence.hash = SHA-256(canonical( object without hash/signature ))
  Evidence.signature = Ed25519(hash bytes)
  Same for AuditRecord.

Crash recovery: onopen, verify chain; ledger.db can be rebuilt from JSONL.
Replay: idempotence via workload_id / evidence id checks at higher layer.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sqlite3

from rtc.protocol.canonical import canonical_json
from rtc.protocol.hashing import sha256_hex
from rtc.protocol.signing import sign_message, verify_message, decode_public_key, decode_signature
from rtc.protocol.validate import validate


GENESIS_HASH = "0" * 64


class Ledger:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = pathlib.Path(data_dir)
        self.evidence_path = self.data_dir / "evidence.jsonl"
        self.audit_path = self.data_dir / "audit.jsonl"
        self.db_path = self.data_dir / "ledger.db"

    # ------------------------------------------------------------------ #
    # JSONL append (authoritative)
    # ------------------------------------------------------------------ #

    def _append_jsonl(self, path: pathlib.Path, obj: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n"
        # atomic append + fsync
        with open(path, "a") as f:
            f.write(line)
            f.flush()
            import os

            os.fsync(f.fileno())

    def _read_jsonl(self, path: pathlib.Path) -> list[dict]:
        if not path.exists():
            return []
        out = []
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                out.append(json.loads(line))
        return out

    def last_evidence_hash(self) -> str:
        items = self._read_jsonl(self.evidence_path)
        if not items:
            return GENESIS_HASH
        return items[-1]["hash"]

    def last_audit_hash(self) -> str:
        items = self._read_jsonl(self.audit_path)
        if not items:
            return GENESIS_HASH
        return items[-1]["hash"]

    def append_evidence(self, evidence: dict) -> None:
        validate(evidence, "evidence")
        # verify hash chain continuity
        expected_prev = self.last_evidence_hash()
        if evidence["prev_hash"] != expected_prev:
            raise ValueError(f"evidence prev_hash mismatch: expected {expected_prev}, got {evidence['prev_hash']}")
        # verify hash
        tmp = dict(evidence)
        sig = tmp.pop("signature")
        h = tmp.pop("hash")
        calc = sha256_hex(canonical_json(tmp))
        if calc != h:
            raise ValueError(f"evidence hash mismatch: calc {calc} != {h}")
        self._append_jsonl(self.evidence_path, evidence)
        self._rebuild_db()

    def append_audit(self, audit: dict) -> None:
        validate(audit, "audit_record")
        expected_prev = self.last_audit_hash()
        if audit["prev_hash"] != expected_prev:
            raise ValueError(f"audit prev_hash mismatch: expected {expected_prev}, got {audit['prev_hash']}")
        tmp = dict(audit)
        sig = tmp.pop("signature")
        h = tmp.pop("hash")
        calc = sha256_hex(canonical_json(tmp))
        if calc != h:
            raise ValueError(f"audit hash mismatch: calc {calc} != {h}")
        self._append_jsonl(self.audit_path, audit)
        self._rebuild_db()

    # ------------------------------------------------------------------ #
    # Chain verification
    # ------------------------------------------------------------------ #

    def verify_chain(self, public_key_str: str | None = None) -> list[str]:
        """Verify hash chain + signatures; return list of errors (empty = ok).

        If public_key_str is None, only hash-chain integrity is checked; else
        signatures are verified against that key.
        """
        errors: list[str] = []
        # Evidence chain
        prev = GENESIS_HASH
        for i, ev in enumerate(self._read_jsonl(self.evidence_path)):
            # hash check
            tmp = dict(ev)
            sig = tmp.pop("signature", None)
            h = tmp.pop("hash", None)
            if h is None or sig is None:
                errors.append(f"evidence[{i}]: missing hash/signature")
                continue
            calc = sha256_hex(canonical_json(tmp))
            if calc != h:
                errors.append(f"evidence[{i}]: hash mismatch calc {calc} != {h}")
            if ev.get("prev_hash") != prev:
                errors.append(f"evidence[{i}]: prev_hash {ev.get('prev_hash')} != expected {prev}")
            prev = h
            if public_key_str is not None:
                try:
                    pub = decode_public_key(public_key_str)
                    sigb = decode_signature(sig)
                    if not verify_message(bytes.fromhex(h), sigb, pub):
                        errors.append(f"evidence[{i}]: signature invalid")
                except Exception as e:
                    errors.append(f"evidence[{i}]: signature verify error {e}")
            # schema
            try:
                validate(ev, "evidence")
            except Exception as e:
                errors.append(f"evidence[{i}]: schema {e}")
        # Audit chain
        prev = GENESIS_HASH
        for i, ar in enumerate(self._read_jsonl(self.audit_path)):
            tmp = dict(ar)
            sig = tmp.pop("signature", None)
            h = tmp.pop("hash", None)
            if h is None or sig is None:
                errors.append(f"audit[{i}]: missing hash/signature")
                continue
            calc = sha256_hex(canonical_json(tmp))
            if calc != h:
                errors.append(f"audit[{i}]: hash mismatch calc {calc} != {h}")
            if ar.get("prev_hash") != prev:
                errors.append(f"audit[{i}]: prev_hash {ar.get('prev_hash')} != expected {prev}")
            prev = h
            if public_key_str is not None:
                try:
                    pub = decode_public_key(public_key_str)
                    sigb = decode_signature(sig)
                    if not verify_message(bytes.fromhex(h), sigb, pub):
                        errors.append(f"audit[{i}]: signature invalid")
                except Exception as e:
                    errors.append(f"audit[{i}]: signature verify error {e}")
            try:
                validate(ar, "audit_record")
            except Exception as e:
                errors.append(f"audit[{i}]: schema {e}")
        return errors

    # ------------------------------------------------------------------ #
    # SQLite projection (rebuildable)
    # ------------------------------------------------------------------ #

    def _rebuild_db(self) -> None:
        """Rebuild ledger.db from JSONL (idempotent)."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.db_path))
        try:
            con.execute("PRAGMA journal_mode=WAL;")
            con.execute("CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, hash TEXT, prev_hash TEXT, workload_id TEXT, json TEXT)")
            con.execute("CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, hash TEXT, prev_hash TEXT, workload_id TEXT, json TEXT)")
            con.execute("DELETE FROM evidence")
            con.execute("DELETE FROM audit")
            for ev in self._read_jsonl(self.evidence_path):
                con.execute(
                    "INSERT INTO evidence (id, hash, prev_hash, workload_id, json) VALUES (?,?,?,?,?)",
                    (ev["id"], ev["hash"], ev["prev_hash"], ev["workload_id"], json.dumps(ev)),
                )
            for ar in self._read_jsonl(self.audit_path):
                con.execute(
                    "INSERT INTO audit (id, hash, prev_hash, workload_id, json) VALUES (?,?,?,?,?)",
                    (ar["id"], ar["hash"], ar["prev_hash"], ar["workload_id"], json.dumps(ar)),
                )
            con.commit()
        finally:
            con.close()

    def rebuild(self) -> None:
        self._rebuild_db()

    # ------------------------------------------------------------------ #
    # Export / import bundle
    # ------------------------------------------------------------------ #

    def export_bundle(self, bundle_dir: pathlib.Path, node_json: dict) -> None:
        """Write bundle_dir/{node.json, evidence.jsonl, audit.jsonl}."""
        import shutil

        bundle_dir = pathlib.Path(bundle_dir)
        bundle_dir.mkdir(parents=True, exist_ok=True)
        bundle_dir.joinpath("node.json").write_text(json.dumps(node_json, indent=2) + "\n")
        # copy jsonls (or create empty)
        for name in ("evidence.jsonl", "audit.jsonl"):
            src = self.data_dir / name
            dst = bundle_dir / name
            if src.exists():
                shutil.copy2(src, dst)
            else:
                dst.write_text("")

    def list_evidence(self) -> list[dict]:
        return self._read_jsonl(self.evidence_path)

    def list_audit(self) -> list[dict]:
        return self._read_jsonl(self.audit_path)
