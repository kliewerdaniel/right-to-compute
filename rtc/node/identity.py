"""Persistent Ed25519 node identity.

Files:
  <data_dir>/identity.key   — 32 bytes raw private key, mode 0o600
  <data_dir>/node.json      — signed Node object (protocol_version, id=ULID, public_key, created_at, signature)

Invariants:
- Private key never leaves node; file mode 0600 enforced.
- ULID is stable per identity (generated once).
- node.json is self-signed (signature over canonical JSON excluding signature).
"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import stat

from rtc.protocol.ids import generate_ulid
from rtc.protocol.signing import encode_public_key, generate_keypair, sign_object
from rtc.protocol.validate import validate

SOFTWARE_VERSION = "rtc/0.1.0"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class NodeIdentity:
    def __init__(self, data_dir: pathlib.Path):
        self.data_dir = pathlib.Path(data_dir)
        self.key_path = self.data_dir / "identity.key"
        self.node_path = self.data_dir / "node.json"
        self._private_key: bytes | None = None
        self._public_key: bytes | None = None
        self._node: dict | None = None

    def init(self, display_name: str | None = None) -> dict:
        """Generate new identity; fails if already exists."""
        if self.key_path.exists() or self.node_path.exists():
            raise FileExistsError(f"identity already exists in {self.data_dir}")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        sk, pk = generate_keypair()
        # write private key 0600
        self.key_path.write_bytes(sk)
        os.chmod(self.key_path, 0o600)
        pub_str = encode_public_key(pk)
        node_id = generate_ulid()
        node: dict = {
            "protocol_version": "rtc/v0",
            "id": node_id,
            "public_key": pub_str,
            "created_at": _utc_now(),
            "software_version": SOFTWARE_VERSION,
        }
        if display_name:
            node["display_name"] = display_name
        # self-sign
        node["signature"] = sign_object(node, sk)
        validate(node, "node")
        self.node_path.write_text(json.dumps(node, indent=2) + "\n")
        self._private_key = sk
        self._public_key = pk
        self._node = node
        return node

    def load(self) -> dict:
        """Load existing identity; validates modes and signature."""
        if not self.key_path.exists():
            raise FileNotFoundError(f"no identity.key in {self.data_dir}")
        if not self.node_path.exists():
            raise FileNotFoundError(f"no node.json in {self.data_dir}")
        # check 0600
        mode = stat.S_IMODE(self.key_path.stat().st_mode)
        if mode != 0o600:
            raise PermissionError(f"identity.key must be 0600, got {oct(mode)}")
        sk = self.key_path.read_bytes()
        if len(sk) not in (32, 64):
            raise ValueError("identity.key must be 32 or 64 bytes")
        if len(sk) == 64:
            sk = sk[:32]
        node = json.loads(self.node_path.read_text())
        validate(node, "node")
        # verify self-signature
        from rtc.protocol.signing import verify_object

        if not verify_object(node, node["public_key"]):
            raise ValueError("node.json signature invalid")
        # also verify key matches public_key
        from rtc.protocol.signing import decode_public_key

        # derive pub from sk and compare
        _, pk = _derive_pub(sk)
        pub_str = encode_public_key(pk)
        if pub_str != node["public_key"]:
            raise ValueError("identity.key does not match node.json public_key")
        self._private_key = sk
        self._public_key = pk
        self._node = node
        return node

    def get_private_key(self) -> bytes:
        if self._private_key is None:
            self.load()
        assert self._private_key is not None
        return self._private_key

    def get_public_key(self) -> bytes:
        if self._public_key is None:
            self.load()
        assert self._public_key is not None
        return self._public_key

    def get_node(self) -> dict:
        if self._node is None:
            self.load()
        assert self._node is not None
        return self._node


def _derive_pub(sk: bytes) -> tuple[bytes, bytes]:
    # reuse generate path: derive via cryptography
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(sk)
    pk = priv.public_key().public_bytes_raw()  # type: ignore[attr-defined]
    return sk, pk
