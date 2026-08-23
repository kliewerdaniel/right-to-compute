"""ULID generation — Crockford base32, 128-bit (48-bit timestamp + 80-bit randomness).

No external dependency. Compatible with ulid-py.

Spec: protocol schemas require pattern ^[0-9A-HJKMNP-TV-Z]{26}$ (Crockford, no I/L/O/U).
"""

from __future__ import annotations

import os
import time

_ENCODING = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ENCODING_LEN = len(_ENCODING)


def generate_ulid() -> str:
    """Generate a ULID string (26 chars, Crockford base32)."""
    # 48-bit timestamp in milliseconds
    ts_ms = int(time.time() * 1000) & 0xFFFFFFFFFFFF  # 48 bits
    # 80-bit randomness
    rand_bytes = os.urandom(10)  # 80 bits
    rand_int = int.from_bytes(rand_bytes, "big")
    # Combine into 128-bit int: timestamp in high 48 bits
    ulid_int = (ts_ms << 80) | rand_int
    # Encode 128 bits as 26 base32 chars (5 bits per char, 26*5=130 bits, top 2 bits zero)
    chars = []
    for i in range(25, -1, -1):
        chars.append(_ENCODING[(ulid_int >> (i * 5)) & 0x1F])
    return "".join(chars)


def is_valid_ulid(s: str) -> bool:
    if len(s) != 26:
        return False
    return all(c in _ENCODING for c in s)
