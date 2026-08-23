"""Hashing — SHA-256 and Blake3 with prefix rules.

Per SIGNING.md §3:
- Evidence.hash / AuditRecord.hash : bare SHA-256 hex (64 chars)
- Content hashes (artifact, inputs, outputs): "sha256:<hex>" or "blake3:<hex>"
- Chain genesis prev_hash is 64 zeros (bare hex).

Blake3 is optional at runtime: if not installed, only sha256 is
supported and blake3 requests raise a clear error.
"""

from __future__ import annotations

import hashlib
from .canonical import canonical_json

try:
    import blake3 as _blake3  # type: ignore

    _HAS_BLAKE3 = True
except ImportError:  # pragma: no cover
    _blake3 = None
    _HAS_BLAKE3 = False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blake3_hex(data: bytes) -> str:
    if not _HAS_BLAKE3:
        raise RuntimeError("blake3 not installed — install extra 'crypto' or use sha256")
    return _blake3.blake3(data).hexdigest()  # type: ignore[union-attr]


def hash_bytes(data: bytes, algo: str = "sha256") -> str:
    """Hash raw bytes, return prefixed string e.g. 'sha256:abc...'."""
    algo = algo.lower()
    if algo == "sha256":
        return f"sha256:{sha256_hex(data)}"
    if algo == "blake3":
        return f"blake3:{blake3_hex(data)}"
    raise ValueError(f"unknown hash algo: {algo}")


def hash_canonical(obj: dict) -> str:
    """Hash canonical JSON of object (excluding hash/signature).
    
    Returns bare SHA-256 hex (for Evidence/AuditRecord.hash).
    """
    canonical = canonical_json(obj)
    return sha256_hex(canonical)


def verify_hash_format(h: str, bare: bool = False) -> bool:
    """Check hash string format."""
    if bare:
        return len(h) == 64 and all(c in "0123456789abcdef" for c in h)
    if h.startswith("sha256:"):
        hexpart = h[7:]
        return len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)
    if h.startswith("blake3:"):
        hexpart = h[7:]
        return len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)
    return False
