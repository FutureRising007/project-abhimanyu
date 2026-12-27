"""Python mirror of the shared JSON contracts.

The JSON Schemas in ``/shared`` (one directory above this package) remain the
canonical source of truth; these Pydantic models mirror them for ergonomic use in
the agents and scanner, and the loaders below expose the raw schemas for contract
tests.

Discovery & proof only: there is deliberately no fix/patch/remediation field.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Mirror the canonical JSON Schemas' `additionalProperties: false`: reject unknown
# keys instead of silently dropping them (a typo'd field, or a stray
# fix/patch/remediation key, now fails loudly at the boundary).
_FORBID = ConfigDict(extra="forbid")

# The canonical schemas live in the /shared root, one level above /shared/py.
_SHARED_DIR = Path(__file__).resolve().parents[2]


def _load(name: str) -> dict[str, Any]:
    return json.loads((_SHARED_DIR / name).read_text(encoding="utf-8"))


def finding_schema() -> dict[str, Any]:
    return _load("finding.schema.json")


def job_schema() -> dict[str, Any]:
    return _load("job.schema.json")


def event_schema() -> dict[str, Any]:
    return _load("event.schema.json")


def constants() -> dict[str, Any]:
    return _load("constants.json")


# --- enums / labels -------------------------------------------------------

Confidence = Literal["confirmed", "potential"]
Squad = Literal["Recon", "WebExploit", "Identity", "SaaSLogic", "AIGauntlet", "SupplyChain", "Synthesis", "Exposure"]


class EventKind(str, Enum):
    thought = "thought"
    probe = "probe"
    finding = "finding"
    status = "status"
    error = "error"


def job_stream(squad: Squad) -> str:
    streams = constants()["streams"]["job_streams"]
    if not isinstance(squad, str) or squad not in streams:
        # "Synthesis" (and any non-dispatched or unhashable non-str input) has no per-node
        # job stream; raise a clear ValueError instead of a bare KeyError or TypeError.
        raise ValueError(
            f"no job stream configured for squad {squad!r} "
            f"(dispatchable squads: {sorted(streams)})"
        )
    return streams[squad]


def event_stream(scan_id: str) -> str:
    return f"events:scan:{scan_id}"


# --- models (mirror the schemas) -----------------------------------------

_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def _validate_rfc3339(v: str) -> str:
    """Keep string type but reject strings that fail JSON Schema `date-time`."""
    if not _RFC3339.match(v):
        raise ValueError(f"not an RFC3339 date-time: {v!r}")
    norm = v.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        datetime.fromisoformat(norm)
    except ValueError as e:
        raise ValueError(f"invalid calendar date-time {v!r}: {e}") from e
    return v


def _reject_bool_str_int(v: Any) -> Any:
    # JSON Schema "integer" rejects booleans and strings ("5"), while Pydantic's lax int
    # mode coerces True->1 and "5"->5. Reject bool/str up front so Pydantic input validation
    # agrees with JSON Schema (floats like 2.0 still follow Pydantic/JSON-Schema integer rules).
    if isinstance(v, (bool, str)):
        raise ValueError("value must be a JSON integer, not a boolean or string")
    return v


class Location(BaseModel):
    model_config = _FORBID
    host: Optional[str] = None
    endpoint: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = Field(default=None, ge=0)

    _line_not_bool_str = field_validator("line", mode="before")(_reject_bool_str_int)


class Evidence(BaseModel):
    # Schemas declare additionalProperties: true — preserve extra keys on round-trip.
    model_config = ConfigDict(extra="allow")
    request: Optional[str] = None
    response: Optional[str] = None
    snippet: Optional[str] = None
    notes: Optional[str] = None


class OracleResult(BaseModel):
    model_config = ConfigDict(extra="allow")
    oracle: str = Field(min_length=1)
    verdict: Literal["pass", "fail", "inconclusive"]
    detail: Optional[str] = None


class Finding(BaseModel):
    model_config = _FORBID
    id: str = Field(min_length=1)
    scan_id: str = Field(min_length=1)
    type: str = Field(min_length=1)
    squad: Squad
    confidence: Confidence
    # `location` and `evidence` are required in finding.schema.json — mirror that here.
    location: Location
    evidence: Evidence
    oracle_result: Optional[OracleResult] = None
    # UUID of this finding's Finding graph node (nodes.id), anchoring its kill-chain; None until linked.
    chain_id: Optional[str] = None
    owasp_ref: Optional[str] = None
    created_at: Optional[str] = None

    @field_validator("created_at")
    @classmethod
    def _check_created_at(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else _validate_rfc3339(v)

    @model_validator(mode="after")
    def _confirmed_requires_passing_oracle(self) -> "Finding":
        # Ground rule #2: `confirmed` means a known non-LLM oracle proved it. Make a false
        # "confirmed" structurally impossible — it MUST carry a passing oracle_result from
        # a canonical oracle id in constants.json (rejected by JSON Schema and Go too).
        # (`potential`/detection findings may carry an inconclusive oracle or none.)
        if self.confidence == "confirmed":
            if self.oracle_result is None or self.oracle_result.verdict != "pass":
                raise ValueError(
                    "a 'confirmed' finding requires oracle_result.verdict == 'pass'"
                )
            if self.oracle_result.oracle not in constants()["oracle_ids"]:
                raise ValueError(
                    f"unknown oracle id {self.oracle_result.oracle!r} for a 'confirmed' finding "
                    f"(expected one of {sorted(constants()['oracle_ids'])})"
                )
        return self


class Surface(BaseModel):
    model_config = ConfigDict(extra="allow")
    kind: Literal["Host", "Endpoint", "CodeFile", "CodeSink", "AuthIdentity", "Secret", "AIEndpoint"]
    value: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    # Schema-aware recon enriches an Endpoint surface so attack tools hit the TARGET's real
    # route/fields instead of hardcoded Juice-Shop paths (all optional; older producers omit them).
    method: Optional[str] = None               # primary HTTP method (POST/PUT for auth/write, else GET)
    path: Optional[str] = None                 # route path, possibly templated (/users/v1/{username})
    query_params: list[str] = Field(default_factory=list)   # discovered query-param names
    fields: list[str] = Field(default_factory=list)         # request-body / form field names
    identity_field: Optional[str] = None       # the username/email field of a login/signup form
    password_field: Optional[str] = None       # the password field of a login/signup form


class Budget(BaseModel):
    model_config = _FORBID
    max_tokens: Optional[int] = Field(default=None, ge=0)
    max_seconds: Optional[int] = Field(default=None, ge=0)
    max_requests: Optional[int] = Field(default=None, ge=0)

    _budget_ints_not_bool_str = field_validator(
        "max_tokens", "max_seconds", "max_requests", mode="before"
    )(_reject_bool_str_int)


class Job(BaseModel):
    model_config = _FORBID
    scan_id: str
    node_id: str
    surface: Surface
    playbook_hint: Optional[str] = None
    budget: Budget = Field(default_factory=Budget)


class Event(BaseModel):
    model_config = _FORBID
    ts: str
    actor: str
    kind: EventKind
    scan_id: Optional[str] = None
    # Required object|string per event.schema.json (None/int/list would fail schema).
    data: dict[str, Any] | str

    @field_validator("ts")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        return _validate_rfc3339(v)


__all__ = [
    "Confidence", "Squad", "EventKind",
    "Location", "Evidence", "OracleResult", "Finding", "Surface", "Budget", "Job", "Event",
    "finding_schema", "job_schema", "event_schema", "constants", "job_stream", "event_stream",
]
