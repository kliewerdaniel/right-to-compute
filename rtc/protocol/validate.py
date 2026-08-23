"""JSON Schema validation for rtc/v0 objects.

- Uses jsonschema (Draft 2020-12)
- Enforces additionalProperties: false and protocol_version const per schema
- Loads schemas from protocol/v0/*.schema.json
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

import jsonschema  # type: ignore[import-untyped]
import jsonschema.validators  # type: ignore[import-untyped]

_PROTOCOL_DIR = pathlib.Path(__file__).parent.parent.parent / "protocol" / "v0"

# Map object type → schema file
_SCHEMA_FILES = {
    "node": "node.schema.json",
    "capability": "capability.schema.json",
    "workload": "workload.schema.json",
    "authorization": "authorization.schema.json",
    "execution": "execution.schema.json",
    "evidence": "evidence.schema.json",
    "verification": "verification.schema.json",
    "settlement": "settlement.schema.json",
    "voucher": "voucher.schema.json",
    "audit_record": "audit_record.schema.json",
    "dispatch_proposal": "dispatch_proposal.schema.json",
    "common": "common.schema.json",
}

# Cache validators
_VALIDATORS: dict[str, jsonschema.validators.Validator] = {}


def _load_schema(name: str) -> dict[str, Any]:
    path = _PROTOCOL_DIR / _SCHEMA_FILES[name]
    with open(path) as f:
        return json.load(f)


def get_validator(name: str) -> jsonschema.validators.Validator:
    if name not in _VALIDATORS:
        schema = _load_schema(name)
        # Use Draft202012Validator
        cls = jsonschema.validators.validator_for(schema)
        cls.check_schema(schema)
        _VALIDATORS[name] = cls(schema)
    return _VALIDATORS[name]


def validate(obj: dict[str, Any], schema_name: str) -> None:
    """Validate object against schema; raise jsonschema.ValidationError on failure."""
    v = get_validator(schema_name)
    v.validate(obj)


def validate_any(obj: dict[str, Any]) -> str:
    """Try each schema; return matching schema name or raise."""
    # Determine by trying required fields? Simpler: try all.
    # But we can use title heuristic: try each and return first that validates.
    for name in _SCHEMA_FILES:
        if name == "common":
            continue
        try:
            validate(obj, name)
            return name
        except jsonschema.ValidationError:
            continue
    raise jsonschema.ValidationError("object does not match any rtc/v0 schema")


def is_valid(obj: dict[str, Any], schema_name: str) -> bool:
    try:
        validate(obj, schema_name)
        return True
    except jsonschema.ValidationError:
        return False
