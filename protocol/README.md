# protocol/

Versioned JSON schemas and signing specification for the Right-to-Compute protocol.

## Contents

| Path | Description |
|---|---|
| `SIGNING.md` | Canonical JSON, hashing (SHA-256/Blake3), Ed25519 signing, hash chaining, transport headers, test-vector plan |
| `v0/common.schema.json` | Shared definitions (ULID, RFC3339, ed25519 keys/signatures, content hashes) |
| `v0/node.schema.json` | `Node` — long-lived identity |
| `v0/capability.schema.json` | `Capability` — declared + measured + delegated capabilities |
| `v0/workload.schema.json` | `Workload` — portable, hardware-agnostic spec |
| `v0/authorization.schema.json` | `Authorization` — node-local decision (granted/denied/human_approval_required) |
| `v0/execution.schema.json` | `Execution` — observation + metering of a run |
| `v0/evidence.schema.json` | `Evidence` — tamper-evident, hash-chained receipt |
| `v0/verification.schema.json` | `Verification` — result of a pluggable verification strategy |
| `v0/settlement.schema.json` | `Settlement` — credit allocation for verified work |
| `v0/voucher.schema.json` | `Voucher` — institutional compute credit |
| `v0/audit_record.schema.json` | `AuditRecord` — global lifecycle audit link |

All schemas are JSON Schema draft 2020-12, `additionalProperties: false`, `protocol_version` const `rtc/v0`.

## Conformance

See `SIGNING.md` for canonical JSON (sorted keys, no whitespace, `signature`/`hash` excluded), SHA-256 chain rules, Ed25519 signing, and `X-RTC-*` transport headers. Test vectors will live under `v0/test-vectors/` (canonical, hash, sign, chain).

All objects are the standard; the Python reference implementation under `rtc/` is a conformant implementation, not the definition.

## Versioning

Breaking changes (new required fields, changed signing input) require a new version directory (`v1/`) and updated `SIGNING.md`. Within `v0`, only optional fields may be added.
