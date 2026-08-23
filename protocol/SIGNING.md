# Signing, Hashing, and Evidence Chaining — Right-to-Compute Protocol v0

- **Version:** `rtc/v0`
- **Companion:** `protocol/v0/*.schema.json`, ADR-002

This document defines the canonical serialization, hashing, signing, verification, and hash-chaining rules for all protocol objects. Conformance is required for interoperability — a Rust node and a Python node must produce identical hashes and valid signatures over the same logical object.

---

## 1. Design Goals

- **Deterministic:** Same logical object → same bytes → same hash → same signature, regardless of language or JSON library.
- **Auditable:** Third parties can verify identity, provenance, and chain integrity without trusting the coordinator.
- **Minimal dependencies:** Only SHA-256 (or Blake3 where noted) and Ed25519. No X.509/DID in v0.
- **Separation:** Signatures prove *who said what*; hash chaining proves *what happened in what order*; verification proves *whether it was correct*.

---

## 2. Canonical JSON

All hashing and signing operate on **canonical JSON**, not on arbitrary JSON text.

### 2.1 Rules

1. **Encoding:** UTF-8, no BOM.
2. **Whitespace:** No insignificant whitespace. Separators are `,` and `:` with no surrounding spaces.
3. **Key ordering:** Object keys are sorted lexicographically by UTF-8 code units (bytewise). Apply recursively to nested objects.
4. **Numbers:** JSON numbers are not used in protocol objects — all numeric values that require determinism are integers. Where numbers appear (e.g. `cpu_seconds`), they are represented as JSON numbers with no trailing zeros and no exponent form; implementations must normalize via `format(value, '.10g')` stripping trailing zeros. Prefer integers where possible.
5. **Strings:** Escaped per RFC 8259 with minimal escaping (`"` , `\`, and control characters `U+0000`–`U+001F` only). No escaped `/`, no escaped unicode beyond required.
6. **Arrays:** Order is significant and preserved as specified. Do not sort arrays.
7. **Null / missing:** Fields with `null` values must be omitted entirely. Optional fields that are absent are not included in canonical form.
8. **Excluded fields:** `signature` and `hash` are **never** included in the canonical form that is hashed or signed. They are computed *from* the canonical form.

### 2.2 Example

Given logical object:

```json
{
  "protocol_version": "rtc/v0",
  "id": "01JABC...",
  "public_key": "ed25519:...",
  "display_name": "node-a",
  "created_at": "2026-08-23T00:00:00Z",
  "software_version": "rtc/0.1.0",
  "signature": "ed25519:..."
}
```

Canonical form for hashing/signing (keys sorted, `signature` removed, no whitespace):

```
{"created_at":"2026-08-23T00:00:00Z","display_name":"node-a","id":"01JABC...","protocol_version":"rtc/v0","public_key":"ed25519:...","software_version":"rtc/0.1.0"}
```

### 2.3 Reference Implementation (Python)

```python
import json

def canonical_json(obj: dict) -> bytes:
    # Remove excluded fields
    filtered = {k: v for k, v in obj.items() if k not in ("signature", "hash")}
    # Recursively sort keys, no whitespace, UTF-8
    return json.dumps(filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Other languages must replicate the same output byte-for-byte.

---

## 3. Hashing

### 3.1 Algorithm

- **Primary:** SHA-256 over canonical JSON bytes.
- **Alternative:** Blake3 is permitted where explicitly noted (e.g. `artifact.hash` may be `blake3:...`), but **evidence chain hashes** (`Evidence.hash`, `Evidence.prev_hash`, `AuditRecord.hash`, `AuditRecord.prev_hash`) are **always SHA-256** for chain uniformity.
- **Encoding:** Lowercase hex, 64 characters (32 bytes). No prefix in chain fields; content hashes use `sha256:<hex>` or `blake3:<hex>` prefix.

### 3.2 What Is Hashed

| Object | Hash field | Input |
|---|---|---|
| `Evidence` | `hash` | `SHA-256(canonical_json(evidence without hash,signature))` |
| `AuditRecord` | `hash` | `SHA-256(canonical_json(audit_record without hash,signature))` |
| Content (artifact, inputs, outputs) | `hash` in Workload/Execution/Evidence | `SHA-256(raw bytes)` or `Blake3(raw bytes)`, prefixed |

### 3.3 Genesis

The first record in any chain uses `prev_hash = "00" * 32` (64 zeros).

---

## 4. Signing

### 4.1 Algorithm

- **Scheme:** Ed25519 (RFC 8032). PureEdDSA, no prehash.
- **Keys:** 32-byte public key, 64-byte signature. Encoded as **base64url without padding** with prefix:
  - Public key: `ed25519:<43 chars>` (32 bytes → 43 base64url chars)
  - Signature: `ed25519:<86 chars>` (64 bytes → 86 base64url chars)
- **Private key storage:** Local-only, OS keychain or file with `0600`. Never transmitted, never held by coordinator.

### 4.2 What Is Signed

| Object | Signed by | Signed payload |
|---|---|---|
| `Node` | Node itself | `canonical_json(node without signature)` |
| `Capability` | Node | `canonical_json(capability without signature)` |
| `Workload` | Author | `canonical_json(workload without signature)` |
| `Authorization` | Node | `canonical_json(authorization without signature)` |
| `Evidence` | Node | `hash` field (32 bytes as raw hash, not hex string) — i.e. `Ed25519_sign(SHA-256(canonical_json(evidence without hash,signature)))` |
| `Verification` | Verifier | `canonical_json(verification without signature)` |
| `Settlement` | Coordinator/settlement authority | `canonical_json(settlement without signature)` |
| `Voucher` | Issuer | `canonical_json(voucher without signature)` |
| `AuditRecord` | Writer (coordinator or node) | `hash` field (same as Evidence) |

**Important:** For `Evidence` and `AuditRecord`, the signature is over the **raw 32-byte hash**, not over the canonical JSON directly. This binds the signature to the chain value. For all other objects, the signature is over the **canonical JSON bytes** directly.

### 4.3 Signature Verification

```python
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def verify(obj: dict, public_key_str: str) -> bool:
    # public_key_str like "ed25519:..."
    pub_b64 = public_key_str.split(":", 1)[1]
    pub = Ed25519PublicKey.from_public_bytes(b64url_decode(pub_b64))
    sig_b64 = obj["signature"].split(":", 1)[1]
    sig = b64url_decode(sig_b64)
    # Evidence/AuditRecord: verify over raw hash bytes
    if "hash" in obj and obj.get("protocol_version") == "rtc/v0" and "prev_hash" in obj:
        msg = bytes.fromhex(obj["hash"])
    else:
        msg = canonical_json(obj)
    pub.verify(sig, msg)
```

---

## 5. Hash Chaining

### 5.1 Per-Node Evidence Chain

Each node maintains its own append-only chain:

```
Evidence[0]: prev_hash = 00..00, hash = H(canonical_json(E0 without hash,sig))
Evidence[1]: prev_hash = hash(E0), hash = H(canonical_json(E1 without hash,sig))
Evidence[2]: prev_hash = hash(E1), ...
```

- The chain is stored as **SQLite + append-only JSONL** (`evidence.jsonl`).
- `verify_chain()` checks: for each `i > 0`, `Evidence[i].prev_hash == Evidence[i-1].hash` and `hash` recomputes correctly and `signature` verifies against `hash`.
- No `UPDATE` or `DELETE` on the ledger — only `append`. History is verified by replaying the chain.

### 5.2 Global Audit Chain

`AuditRecord` forms a global chain (ordered by creation) linking the full lifecycle per workload. Same chaining rule, independent from per-node evidence chains.

### 5.3 Export and Portability

A node can export its identity + full evidence chain as a bundle:

```
node-bundle/
  node.json
  evidence.jsonl   # ordered, hash-chained
  audit.jsonl      # relevant audit records
```

Any third party holding the bundle and the public keys can run `verify_chain()` and reconstruct provenance: *which node, what artifact, what inputs, what outputs, what verification, what settlement*.

---

## 6. Transport Headers

When objects are transmitted over HTTP/JSON (v0 transport), signatures are also conveyed in headers for early rejection without parsing the body:

```
X-RTC-Public-Key: ed25519:<43 chars>
X-RTC-Signature: ed25519:<86 chars>
X-RTC-Hash: <64 hex chars>          # for Evidence/AuditRecord
Content-Type: application/json
```

- Body must still contain `signature`/`hash` fields — headers are a convenience, not a replacement.
- Receiver must verify both header and body signatures match and are valid. Mismatch → reject.

---

## 7. Nonce and Replay Protection

- Every `Workload`, `Authorization`, `Evidence`, `Verification`, `Settlement` carries a unique `id` (ULID). Receivers must reject duplicate `id` with differing content.
- `Authorization.expires_at` and `Capability.expires_at` bound the window for replay.
- Evidence chain `prev_hash` prevents reordering.

---

## 8. Versioning

- All objects carry `protocol_version: "rtc/v0"`. Verification must reject objects with unknown versions.
- Breaking changes (new required fields, changed signing input) require a new version directory (`protocol/v1/`) and updated `SIGNING.md`.
- Within `v0`, only optional fields may be added; they are omitted when absent and do not affect canonical form of older objects.

---

## 9. Test Vectors (to be added)

`protocol/v0/test-vectors/` will contain:

- `canonical-json/` — input object + expected canonical bytes
- `hash/` — canonical bytes + expected SHA-256 hex
- `sign/` — keypair + message + expected signature
- `chain/` — 3-record evidence chain with known hashes and signatures for `verify_chain()` testing

Implementations must pass these vectors to be considered conformant.

---

## 10. References

- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)
- RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format
- ADR-002 — Protocol Objects and Lifecycle
- `protocol/v0/*.schema.json` — Object schemas
