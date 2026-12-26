"""Zero-dependency JSON Schema subset validator for permanent contract tests.

The `agents` runtime venv intentionally does NOT depend on `jsonschema`, so this helper
implements the exact draft-2020-12 keywords used by `shared/finding.schema.json` and
`shared/event.schema.json` (`type`, `properties`, `required`, `additionalProperties`,
`enum`, `const`, `minimum`, `minLength`, `format: date-time`, `allOf`, `if`/`then`).
This keeps cross-language contract parity enforced in plain `uv run pytest` forever
instead of only in an ad-hoc script run with extra packages (LOW-05 #7).
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]

_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def finding_schema() -> dict:
    return json.loads((_ROOT / "shared" / "finding.schema.json").read_text(encoding="utf-8"))


def event_schema() -> dict:
    return json.loads((_ROOT / "shared" / "event.schema.json").read_text(encoding="utf-8"))


def job_schema() -> dict:
    return json.loads((_ROOT / "shared" / "job.schema.json").read_text(encoding="utf-8"))


def _is_type(value: Any, t: str) -> bool:
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "integer":
        # Draft 2020-12 treats floats with zero fractional part (e.g. 2.0) as integers,
        # matching the `jsonschema` reference implementation; booleans are not integers.
        if isinstance(value, bool):
            return False
        if isinstance(value, int):
            return True
        return isinstance(value, float) and value.is_integer()
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    raise AssertionError(f"unsupported JSON Schema type keyword {t!r} in test helper")


def _is_rfc3339(v: str) -> bool:
    if not isinstance(v, str) or not _RFC3339.match(v):
        return False
    norm = v.replace("z", "+00:00").replace("Z", "+00:00")
    norm = norm[:10] + "T" + norm[11:]
    try:
        dt = datetime.fromisoformat(norm)
        return dt.tzinfo is not None
    except ValueError:
        return False


def validate_schema(inst: Any, schema: dict) -> bool:
    if not isinstance(schema, dict):
        raise AssertionError(f"unsupported schema node {schema!r}")

    if "allOf" in schema:
        if not all(validate_schema(inst, sub) for sub in schema["allOf"]):
            return False

    if "if" in schema:
        if validate_schema(inst, schema["if"]):
            if "then" in schema and not validate_schema(inst, schema["then"]):
                return False
        elif "else" in schema and not validate_schema(inst, schema["else"]):
            return False
        # JSON Schema `if` without matching branch imposes no constraint itself.

    if "const" in schema and inst != schema["const"]:
        return False
    if "enum" in schema and inst not in schema["enum"]:
        return False

    if "type" in schema:
        types = schema["type"]
        types_list = [types] if isinstance(types, str) else list(types)
        if not any(_is_type(inst, t) for t in types_list):
            return False

    if isinstance(inst, str):
        if "minLength" in schema and len(inst) < schema["minLength"]:
            return False
        if schema.get("format") == "date-time" and not _is_rfc3339(inst):
            return False

    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            return False

    if isinstance(inst, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in inst:
                return False
        for key, val in inst.items():
            if key in props:
                if not validate_schema(val, props[key]):
                    return False
            else:
                ap = schema.get("additionalProperties", True)
                if ap is False:
                    return False
                if isinstance(ap, dict) and not validate_schema(val, ap):
                    return False

    if isinstance(inst, list) and "items" in schema:
        if not all(validate_schema(item, schema["items"]) for item in inst):
            return False
    return True
