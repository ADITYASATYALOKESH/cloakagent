"""The privacy boundary -- the airlock.

This is the only path from the machine to the model. Two mechanisms make the
boundary enforced rather than advisory:

**Type separation.** `send()` accepts `SanitizedContext` and rejects anything
deriving from `NeverEgress`. Passing a `RawObservation` to the model is not a
mistake that can be made by accident: it does not typecheck, and it raises here
for dynamically constructed calls.

**Egress re-scan, fail closed.** The payload is serialized exactly as it will be
transmitted, then scanned again by the same detector pipeline that drove the
cloaking. Any hit raises `BoundaryViolation` and nothing is sent.

The re-scan is deliberately redundant. On the happy path it finds nothing, which
is the point: its job is to convert any future regression in the cloaker into a
loud, logged, counted failure instead of a silent leak. The violation count is a
reported metric, not a debugging aid.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from cloakagent.core.errors import BoundaryViolation, RawEgressAttempt
from cloakagent.core.types import (
    BoundaryMode,
    Detection,
    NeverEgress,
    SanitizedContext,
)
from cloakagent.privacy.detectors.base import DetectorPipeline


class EgressRecord:
    """What crossed the boundary on one step, and what it cost.

    Retained so the evaluation can count exposure over the exact bytes that were
    transmitted rather than over a reconstruction of them.
    """

    __slots__ = ("payload", "char_count", "token_estimate", "violations", "mode")

    def __init__(
        self,
        payload: str,
        *,
        violations: list[str] | None = None,
        mode: BoundaryMode = BoundaryMode.ENFORCED,
    ) -> None:
        self.payload = payload
        self.char_count = len(payload)
        # Deliberately a rough estimate. Exact tokenization differs per model,
        # and context reduction is reported as a *ratio* between configurations,
        # where a consistent approximation is sufficient and provider-neutral.
        self.token_estimate = max(1, len(payload) // 4)
        self.violations = violations or []
        self.mode = mode

    def audit_view(self) -> dict[str, Any]:
        return {
            "chars": self.char_count,
            "tokens_est": self.token_estimate,
            "violations": self.violations,
            "mode": str(self.mode),
        }


class PrivacyBoundary:
    """The egress gate."""

    def __init__(
        self,
        pipeline: DetectorPipeline,
        *,
        mode: BoundaryMode = BoundaryMode.ENFORCED,
        allow_categories: set[str] | None = None,
        on_egress: Callable[[EgressRecord], None] | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.mode = mode
        # Categories tolerated in outbound payloads. Empty by default: a
        # sanitized context should contain none.
        self.allow_categories = allow_categories or set()
        self.on_egress = on_egress
        # Exact-match check against the values the user supplied. Set by
        # `AgentCore`, which owns the vault.
        self.known_values: Callable[[str], list[str]] | None = None

        self.violation_count = 0
        self.egress_count = 0
        self.total_tokens_est = 0

    # -- the gate ---------------------------------------------------------- #

    def send(self, context: SanitizedContext) -> str:
        """Validate `context` and return the payload cleared for transmission.

        Returns the rendered string rather than calling the model itself. The
        boundary's single responsibility is deciding what may leave; choosing a
        backend is the LLM layer's job, and keeping those separate is what lets
        the boundary be tested without a model.
        """
        self._reject_never_egress(context)

        payload = context.render()

        if self.mode is BoundaryMode.PASSTHROUGH:
            # The raw-context baseline. No sanitization, and the mode is recorded
            # on the record and every audit event so no result can be
            # misattributed to the protected configuration.
            record = EgressRecord(payload, mode=self.mode)
            self._account(record)
            return payload

        violations = self._rescan(payload)
        if violations:
            self.violation_count += 1
            record = EgressRecord(payload, violations=violations, mode=self.mode)
            if self.on_egress is not None:
                self.on_egress(record)
            raise BoundaryViolation(violations)

        record = EgressRecord(payload, mode=self.mode)
        self._account(record)
        return payload

    def _reject_never_egress(self, candidate: object) -> None:
        """Refuse anything marked never-egress.

        The static type of `send()` already prevents this. This check catches the
        dynamic cases static types cannot: deserialized objects, duck-typed test
        doubles, and `**kwargs` plumbing.
        """
        if isinstance(candidate, NeverEgress):
            raise RawEgressAttempt(type(candidate).__name__)
        if not isinstance(candidate, SanitizedContext):
            raise RawEgressAttempt(type(candidate).__name__)

    def _rescan(self, payload: str) -> list[str]:
        """Re-scan the outbound payload. Returns offending category names."""
        detections, failed = self.pipeline.scan_text(payload, source="egress", field="egress")

        # A detector that crashed during the egress check cannot be waved
        # through: an unscanned payload is indistinguishable from an unsafe one.
        if failed:
            return [f"detector-failed:{name}" for name in failed]

        known = self.known_values(payload) if self.known_values is not None else []
        return known + [
            str(d.category)
            for d in self._excluding_placeholders(detections, payload)
            if str(d.category) not in self.allow_categories
        ]

    @staticmethod
    def _excluding_placeholders(
        detections: list[Detection], payload: str
    ) -> list[Detection]:
        """Drop hits that landed on placeholder text rather than real data.

        Without this the gate would fight itself: `[EMAIL_1]` can satisfy a
        loose pattern, and flagging the cloaker's own output would make every
        successfully sanitized step look like a violation.
        """
        from cloakagent.privacy.vault import PLACEHOLDER_RE

        spans = [m.span() for m in PLACEHOLDER_RE.finditer(payload)]
        if not spans:
            return detections
        return [
            d
            for d in detections
            if not any(s <= d.start and d.end <= e for s, e in spans)
        ]

    def _account(self, record: EgressRecord) -> None:
        self.egress_count += 1
        self.total_tokens_est += record.token_estimate
        if self.on_egress is not None:
            self.on_egress(record)

    # -- reporting --------------------------------------------------------- #

    @property
    def enforced(self) -> bool:
        return self.mode is BoundaryMode.ENFORCED

    def stats(self) -> dict[str, Any]:
        return {
            "mode": str(self.mode),
            "egress_count": self.egress_count,
            "violation_count": self.violation_count,
            "total_tokens_est": self.total_tokens_est,
        }

    @classmethod
    def passthrough(cls, pipeline: DetectorPipeline, **kwargs: Any) -> PrivacyBoundary:
        """Construct a boundary that performs no sanitization.

        Exists solely to implement the raw-context baseline agent used for
        comparison in the evaluation. Named explicitly so it can never be reached
        by defaulting -- producing a baseline result requires asking for one.
        """
        return cls(pipeline, mode=BoundaryMode.PASSTHROUGH, **kwargs)
