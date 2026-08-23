"""Capability validation — ADR-005 §3-§7, §11, §13.

Four-state invariant (ADR-005 §2):
  declared → measured → delegated → authorized

  • declared  — self-reported host info (never authority)
  • measured  — benchmark-observed capacity at time T with suite S (never authority)
  • delegated — explicit owner grant in Capability.delegation (only this is schedulable)
  • authorized — per-workload grant via PolicyEngine + Authorization

Governing invariant: eligibility may be informed by capability information;
execution authority only from current delegation + node-local authorization.

This module validates that a Capability object is safe to *consider* for eligibility,
and whether its delegated slice is *currently* authoritative. It is transport-free;
it checks signatures, identity binding, expiry, revocation, and measurement provenance.

Revocation / withdrawal (ADR-005 §7, §12):
  - delegation.json removed or zeroed on disk → effective delegation is zero/empty
  - Capability.expires_at in the past → not schedulable (stale must not become authority)
  - re-signed Capability with tighter delegation supersedes cached copy atomically

Measurement is not execution evidence (ADR-005 §13): measured never widens delegation,
never produces Evidence, never settles.
"""

from __future__ import annotations

import datetime
import json
import pathlib
import re
from dataclasses import dataclass

from rtc.protocol.validate import validate
from rtc.protocol.signing import verify_object

_BENCH_SUITE_RE = re.compile(r"^rtc-bench/.+")


def _parse_rfc3339_utc(s: str) -> datetime.datetime:
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


@dataclass(frozen=True)
class CapabilityValidation:
    ok: bool
    reason: str
    code: str  # ok | schema | protocol_version | signature | node_binding | expired | measurement | trust_level


def validate_measurement(measured: dict, now: datetime.datetime) -> CapabilityValidation:
    """Validate measured provenance per ADR-005 §5.

    Required when measured is present:
      - benchmarked_at: RFC3339, not in the future (allow 60s clock skew)
      - benchmark_suite_version: ^rtc-bench/.+
    Schema already enforces types; this enforces provenance semantics.
    """
    suite = measured.get("benchmark_suite_version")
    if suite is not None and not _BENCH_SUITE_RE.match(str(suite)):
        return CapabilityValidation(False, f"benchmark_suite_version must match ^rtc-bench/, got {suite!r}", "measurement")
    b_at = measured.get("benchmarked_at")
    if b_at is not None:
        try:
            dt = _parse_rfc3339_utc(str(b_at))
        except Exception as e:
            return CapabilityValidation(False, f"benchmarked_at invalid RFC3339: {b_at!r}: {e}", "measurement")
        # allow 60s future skew, but not far future (stale bene suite that claims future measurement)
        if dt > now + datetime.timedelta(seconds=60):
            return CapabilityValidation(False, f"benchmarked_at {b_at!r} is in the future", "measurement")
        if suite is None:
            return CapabilityValidation(False, "benchmarked_at present but benchmark_suite_version missing", "measurement")
    else:
        if suite is not None:
            return CapabilityValidation(False, "benchmark_suite_version present but benchmarked_at missing", "measurement")
    return CapabilityValidation(True, "ok", "ok")


def validate_capability(
    capability: dict,
    node_public_key: str,
    expected_node_id: str,
    now: datetime.datetime | None = None,
) -> CapabilityValidation:
    """Validate a Capability object for eligibility (not authorization).

    Checks in order:
      1. schema (additionalProperties:false, required, patterns)
      2. protocol_version == rtc/v0
      3. node_id == expected_node_id (identity binding)
      4. signature valid against node_public_key (Ed25519, canonical JSON)
      5. not expired (expires_at > now)
      6. trust_level is known (schema) — informational, no authority side-effect
      7. if measured present, provenance valid (benchmarked_at, suite version, not future)

    Revocation case: if delegation is all-zero/empty, this still validates as `ok`
    (an empty delegation is a valid, least-privilege state — it simply makes
    any requested > 0 fail the later `⊆ current delegation` gate in dispatch).
    Stale/expired always fails here so coordinator cannot schedule against it.

    Returns CapabilityValidation.ok True only if safe to consider for scheduling.
    Delegation authority is still enforced separately by `validate_dispatch` subset gate.
    """
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    # 1. schema
    try:
        validate(capability, "capability")
    except Exception as e:
        return CapabilityValidation(False, f"schema invalid: {e}", "schema")
    # 2. protocol_version
    if capability.get("protocol_version") != "rtc/v0":
        return CapabilityValidation(False, f"protocol_version must be rtc/v0, got {capability.get('protocol_version')!r}", "protocol_version")
    # 3. identity binding
    if capability.get("node_id") != expected_node_id:
        return CapabilityValidation(False, f"node_id {capability.get('node_id')!r} != expected {expected_node_id!r}", "node_binding")
    # 4. signature — must verify against node_public_key
    if not verify_object(capability, node_public_key):
        return CapabilityValidation(False, "capability signature invalid (forged or mutated delegation/trust_level)", "signature")
    # 5. expiry — stale must not be schedulable
    exp_s = capability.get("expires_at", "")
    try:
        expires_at = _parse_rfc3339_utc(str(exp_s))
    except Exception as e:
        return CapabilityValidation(False, f"expires_at invalid RFC3339: {exp_s!r}: {e}", "expired")
    if now >= expires_at:
        return CapabilityValidation(False, f"capability expired at {exp_s!r}", "expired")
    # 6. measured provenance (if present)
    measured = capability.get("measured")
    if measured is not None:
        mv = validate_measurement(measured, now)
        if not mv.ok:
            return mv
    return CapabilityValidation(True, "ok", "ok")


def current_delegation(
    data_dir: pathlib.Path,
    node: dict,
    now: datetime.datetime | None = None,
) -> tuple[dict, dict | None, CapabilityValidation | None]:
    """Load current delegation and capability from <data_dir>.

    Returns (delegation, capability_or_none, capability_validation_or_none).

    - delegation is from delegation.json if present, else least-privilege zeros.
    - If capability.json exists, it is validated via validate_capability. When that
      validation fails with code == expired|schema|signature|node_binding|measurement,
      delegation is treated as *not currently schedulable* — caller should treat the
      node as unavailable for scheduling even though delegation values exist on disk.
    - If capability.json is absent or invalid due to expiry/sig, delegation on disk
      may be stale but the return still reports the zero-authority posture: the
      dispatch gate `requested ⊆ delegation` will still deny, and the validation
      result explains why the capability itself is not eligible.

    Callers that decide authorization must:
      - deny any requested > 0 when capability validation != ok (even if raw delegation
        dict has capacity), to prevent stale-cache authority
      - enforce `requested ⊆ delegation` via dispatch subset gate when capability ok
    """
    from rtc.capability.provider import CapabilityProvider

    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    cp = CapabilityProvider(pathlib.Path(data_dir))
    # raw delegation from file (or zeros)
    delegation = cp.get_delegation()
    # try to load capability
    if not cp.cap_path.exists():
        return delegation, None, None
    try:
        cap = json.loads(cp.cap_path.read_text())
    except Exception:
        return delegation, None, CapabilityValidation(False, "capability.json unreadable", "schema")
    v = validate_capability(cap, node["public_key"], node["id"], now=now)
    # When capability is expired/revoked/sig-bad, do not treat raw delegation as authoritative
    # for scheduling — the safe posture is to force DENY by treating current
    # schedulable delegation as empty (least privilege) rather than raw values.
    # The validator tells the coordinator why eligibility is denied; the dispatch gate
    # separately denies requested > 0 against the (now zero) delegation.
    if not v.ok and v.code in ("expired", "signature", "node_binding", "schema", "measurement", "protocol_version"):
        zero = {"cpu_cores": 0, "memory_mb": 0, "accelerator_share": 0, "max_concurrent_jobs": 1, "allowed_runtimes": [], "network": "none"}
        return zero, cap, v
    return delegation, cap, v
