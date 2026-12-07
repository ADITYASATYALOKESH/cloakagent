"""Audit event schema."""

from __future__ import annotations

import time
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from cloakagent.core.types import BoundaryMode, MinimizationStrategy


class Stage(StrEnum):
    """Pipeline stages. One event per stage per step.

    `EGRESS` is the load-bearing stage for evaluation: it captures the exact
    payload that crossed the boundary, which is what privacy exposure is counted
    over.
    """

    TASK_START = "task_start"
    OBSERVE = "observe"
    DETECT = "detect"
    CLOAK = "cloak"
    MINIMIZE = "minimize"
    EGRESS = "egress"
    BOUNDARY_VIOLATION = "boundary_violation"
    LLM_RESPONSE = "llm_response"
    POLICY = "policy"
    APPROVAL = "approval"
    VAULT_RESOLVE = "vault_resolve"
    VAULT_DENIED = "vault_denied"
    EXECUTE = "execute"
    ERROR = "error"
    TASK_END = "task_end"


class AuditEvent(BaseModel):
    """A single audit record.

    `boundary_mode` and `strategy` are stamped on every event rather than recorded
    once per run. Redundant, but it makes each line independently interpretable
    and removes any possibility of attributing a baseline result to the protected
    configuration during analysis.
    """

    run_id: str
    task_id: str
    step: int
    stage: Stage
    timestamp: float = Field(default_factory=time.time)
    duration_ms: float | None = None
    boundary_mode: BoundaryMode = BoundaryMode.ENFORCED
    strategy: MinimizationStrategy | None = None
    data: dict[str, Any] = Field(default_factory=dict)
