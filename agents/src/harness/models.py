"""The playbook schema — one attack expressed as config, not code."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from rts_contracts import Squad

# extra='forbid' rejects mistyped keys (e.g. `steps:` from stale docs) and `direct_sequence`
# being required non-empty prevents an omitted/empty `direct_sequence` from silently
# producing a 0-step run.
_STRICT = ConfigDict(extra="forbid")


class SurfaceMatch(BaseModel):
    model_config = _STRICT
    trigger: str  # a tag the Layer-1 scanner sets on a node (e.g. object_id_in_path)

    @field_validator("trigger")
    @classmethod
    def _non_empty_trigger(cls, v: str) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("surface_match.trigger must be a non-empty string")
        return v.strip()


class OracleSpec(BaseModel):
    model_config = _STRICT
    type: str                                   # an id in the oracle registry
    pass_condition: Optional[str] = None        # human-readable


class ConfidenceRule(BaseModel):
    model_config = _STRICT
    confirmed: Optional[str] = None
    potential: Optional[str] = None


class Step(BaseModel):
    """One step of the deterministic (no-LLM) path. args may contain {"$ref": "a.basket_id"}
    placeholders resolved against the blackboard at run time."""
    model_config = _STRICT
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class Playbook(BaseModel):
    model_config = _STRICT

    id: str
    squad: Squad                                # a real squad (invalid value fails at LOAD, not emit)
    owasp_ref: Optional[str] = None
    surface_match: SurfaceMatch

    # agent-facing
    objective: str                              # what the agent is trying to establish
    framing: Optional[str] = None               # extra legitimate context (lab/authorization)
    tools: list[str] = Field(default_factory=list)   # toolbox tool names exposed to the LLM
    # Optional model-role override (e.g. "commander"); when unset the squad's role is used.
    # Python-only; it never changes the cross-language Squad enum or the proof path.
    role: Optional[str] = None

    # deterministic fallback path. Required non-empty for a normal playbook (0-step runs never
    # load); may be empty for an open_ended agent-only playbook (enforced in _mode_consistency).
    direct_sequence: list[Step] = Field(default_factory=list)

    # verification. A normal playbook names ONE oracle; an open_ended playbook names a battery
    # via `verification_oracles` and may omit `verification_oracle` (see _mode_consistency).
    verification_oracle: Optional[OracleSpec] = None
    # Human-readable rule documentation (oracle verdict always decides confidence;
    # confidence_for never derives labels from free-text rule prose).
    confidence_rule: ConfidenceRule = Field(default_factory=ConfidenceRule)
    # Declared ceiling label documented for authors; validated against contract labels.
    # Runtime confidence is still computed solely by confidence_for(oracle verdict).
    default_confidence: Literal["confirmed", "potential"] = "confirmed"

    # Track B — open-ended exploitation mode. When True the harness runs the agent loop then the
    # generic oracle BATTERY (verification_oracles) over the recorded run, emitting one finding
    # per passing oracle. `["*"]` means every registered oracle. See harness/battery.py.
    open_ended: bool = False
    verification_oracles: Optional[list[str]] = None

    @model_validator(mode="after")
    def _mode_consistency(self) -> "Playbook":
        # A normal playbook MUST carry a deterministic sequence and exactly one oracle (preserves
        # the old guarantees); an open_ended playbook MUST name a non-empty oracle battery and may
        # omit both. Enforced at LOAD so a misconfigured playbook never runs.
        if self.open_ended:
            if not self.verification_oracles:
                raise ValueError(
                    f"open_ended playbook {self.id!r} must list verification_oracles "
                    f"(oracle ids, or ['*'] for all)"
                )
        else:
            if len(self.direct_sequence) < 1:
                raise ValueError(
                    f"playbook {self.id!r} needs a non-empty direct_sequence "
                    f"(or set open_ended: true with verification_oracles)"
                )
            if self.verification_oracle is None:
                raise ValueError(f"playbook {self.id!r} must name a verification_oracle")
        return self

    @model_validator(mode="after")
    def _oracle_is_registered(self) -> "Playbook":
        # Fail at LOAD if any named oracle id doesn't exist, instead of KeyError AFTER the attack
        # has already run. Lazy import avoids a circular import with the oracle registry.
        from .oracles import ORACLES
        if self.verification_oracle is not None and self.verification_oracle.type not in ORACLES:
            raise ValueError(
                f"playbook {self.id!r} names unknown oracle "
                f"{self.verification_oracle.type!r} (registered: {sorted(ORACLES)})"
            )
        for oid in (self.verification_oracles or []):
            if oid != "*" and oid not in ORACLES:
                raise ValueError(
                    f"playbook {self.id!r} names unknown oracle {oid!r} "
                    f"(registered: {sorted(ORACLES)})"
                )
        return self

    def confidence_for(self, verdict: str) -> Optional[str]:
        """Map a non-LLM oracle verdict -> the confidence label for the finding row.

        - ``"pass"`` -> ``"confirmed"`` (oracle-verified proof).
        - ``"inconclusive"`` -> ``"potential"`` (located + evidenced; reported in full,
          never discarded and never upgraded by ``default_confidence`` prose).
        - ``"fail"`` (or any other verdict) -> ``None``: the control held / check failed,
          so NO vulnerability finding row is emitted (distinct from ``inconclusive``).
        """
        if verdict == "pass":
            return "confirmed"
        if verdict == "inconclusive":
            return "potential"
        return None  # fail -> the control held, no vuln finding row
