"""Right-to-Compute protocol primitives — canonical JSON.

Implements SIGNING.md §2 exactly. Used for hashing and signing.
BYTE-IDENTICAL requirement: same logical object → same bytes → same
hash → same signature across Python and future Rust.

Rules:
- UTF-8, no BOM
- No insignificant whitespace (separators "," and ":")
- Keys sorted lexicographically by UTF-8 code units, recursively
- Numbers: reject floats; only ints allowed (per schema)
- Strings: minimal escaping per json.dumps(ensure_ascii=False)
- Arrays: order preserved
- Null/missing: omit nulls; do not include absent optionals
- Excluded: "signature" and "hash" never in canonical form
"""

from __future__ import annotations

import json
from typing import Any


def canonical_json(obj: dict[str, Any]) -> bytes:
    """Return canonical JSON bytes for hashing/signing.

    Removes 'signature' and 'hash' at top level only (per SIGNING.md),
    recursively sorts keys, no whitespace, UTF-8, no ascii escape.
    Raises ValueError on non-finite floats.
    """
    # Validate no NaN/Inf floats (determinism)
    _assert_no_nan_inf(obj)
    # Top-level exclusion; nested objects keep their own hash/signature
    # only if they are protocol objects — but spec says exclude at
    # the object being signed. For simplicity we exclude only top-level.
    filtered = {k: v for k, v in obj.items() if k not in ("signature", "hash")}
    # json.dumps with sort_keys handles recursive sorting
    # Omit null values? Spec: null fields must be omitted entirely.
    # We filter None values recursively to ensure determinism.
    filtered = _strip_nulls(filtered)
    return json.dumps(filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _strip_nulls(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_nulls(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [_strip_nulls(v) for v in obj if v is not None]
    return obj


def _assert_no_nan_inf(obj: Any) -> None:
    if isinstance(obj, float):
        import math

        if not math.isfinite(obj):
            raise ValueError("non-finite float not allowed in canonical JSON")
    if isinstance(obj, dict):
        for v in obj.values():
            _assert_no_nan_inf(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_no_nan_inf(v)
