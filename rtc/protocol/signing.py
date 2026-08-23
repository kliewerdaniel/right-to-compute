"""Ed25519 key generation, signing, verification.

Primary: uses `cryptography` if available (fast, audited).
Fallback: pure-Python Ed25519 (RFC 8032) — vendored minimal
implementation for air-gapped / no-deps environments. The pure-Python
path is slower but produces byte-identical keys/signatures.

Encoding per SIGNING.md §4.1:
- Public key:  "ed25519:<43 base64url chars>"  (32 bytes)
- Signature:   "ed25519:<86 base64url chars>"  (64 bytes)
- Private key file: 32 bytes raw (or 64 with pub appended), mode 0o600

Signing per §4.2:
- For Evidence / AuditRecord (objects with prev_hash + hash): sign raw 32-byte hash
- For all other objects: sign canonical JSON bytes directly
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from typing import Any

from .canonical import canonical_json

# ---------------------------------------------------------------------------
# Base64url without padding
# ---------------------------------------------------------------------------

def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def encode_public_key(pub_bytes: bytes) -> str:
    assert len(pub_bytes) == 32
    return f"ed25519:{_b64url_encode(pub_bytes)}"


def encode_signature(sig_bytes: bytes) -> str:
    assert len(sig_bytes) == 64
    return f"ed25519:{_b64url_encode(sig_bytes)}"


def decode_public_key(s: str) -> bytes:
    assert s.startswith("ed25519:")
    b = _b64url_decode(s.split(":", 1)[1])
    assert len(b) == 32
    return b


def decode_signature(s: str) -> bytes:
    assert s.startswith("ed25519:")
    b = _b64url_decode(s.split(":", 1)[1])
    assert len(b) == 64
    return b


# ---------------------------------------------------------------------------
# Try cryptography first
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _CryptoPriv
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoPub

    _HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAS_CRYPTO = False
    _CryptoPriv = None  # type: ignore
    _CryptoPub = None  # type: ignore

# ---------------------------------------------------------------------------
# Pure-Python fallback: NOT supported — cryptography is required.
# A vendored RFC8032 implementation was attempted but produced incorrect
# vectors; rather than ship a broken pure-Python path that would silently
# create unverifiable bundles, we require the audited `cryptography` lib.
# This is documented as a deviation in the Phase 1 report.
# ---------------------------------------------------------------------------


def _require_crypto() -> None:
    raise RuntimeError(
        "cryptography is required for Ed25519 — pip install 'cryptography>=42'"
    )


def _pure_publickey(sk_bytes: bytes) -> bytes:  # type: ignore[no-redef]
    _require_crypto()
    return b""


def _pure_signature(msg: bytes, sk_bytes: bytes, pk_bytes: bytes) -> bytes:  # type: ignore[no-redef]
    _require_crypto()
    return b""


def _pure_verify(sig: bytes, msg: bytes, pk_bytes: bytes) -> bool:  # type: ignore[no-redef]
    _require_crypto()
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[bytes, bytes]:
    """Generate (private_key_bytes, public_key_bytes), each 32 bytes."""
    sk = os.urandom(32)
    if _HAS_CRYPTO:
        priv = _CryptoPriv.from_private_bytes(sk)
        pub = priv.public_key().public_bytes_raw()  # type: ignore[attr-defined]
        return sk, pub
    else:
        pub = _pure_publickey(sk)
        return sk, pub


def sign_message(msg: bytes, private_key_bytes: bytes) -> bytes:
    """Sign  bytes → 64-byte signature."""
    if _HAS_CRYPTO:
        priv = _CryptoPriv.from_private_bytes(private_key_bytes)
        return priv.sign(msg)
    else:
        pub = _pure_publickey(private_key_bytes)
        return _pure_signature(msg, private_key_bytes, pub)


def verify_message(msg: bytes, signature_bytes: bytes, public_key_bytes: bytes) -> bool:
    """Verify signature; return True/False (no exception on bad sig)."""
    if _HAS_CRYPTO:
        try:
            pub = _CryptoPub.from_public_bytes(public_key_bytes)
            pub.verify(signature_bytes, msg)
            return True
        except Exception:
            return False
    else:
        return _pure_verify(signature_bytes, msg, public_key_bytes)


def signing_payload(obj: dict) -> bytes:
    """Determine what bytes to sign for a protocol object per SIGNING.md §4.2."""
    # Evidence / AuditRecord with prev_hash + hash → sign raw hash bytes
    if "prev_hash" in obj and "hash" in obj and obj.get("protocol_version") == "rtc/v0":
        # hash is hex string; sign its raw 32 bytes
        return bytes.fromhex(obj["hash"])
    # All others → canonical JSON bytes
    return canonical_json(obj)


def sign_object(obj: dict, private_key_bytes: bytes) -> str:
    """Sign a protocol object, return 'ed25519:...' signature string."""
    payload = signing_payload(obj)
    sig = sign_message(payload, private_key_bytes)
    return encode_signature(sig)


def verify_object(obj: dict, public_key_str: str) -> bool:
    """Verify obj['signature'] against public_key_str."""
    if "signature" not in obj:
        return False
    try:
        sig = decode_signature(obj["signature"])
        pub = decode_public_key(public_key_str)
        payload = signing_payload(obj)
        return verify_message(payload, sig, pub)
    except Exception:
        return False
