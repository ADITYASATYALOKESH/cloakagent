"""Deterministic adapter for tests and offline demos.

This is what makes the full agent loop testable end to end. Every other
component can be exercised against a real browser with a real policy and a real
vault while the reasoning step stays fixed, so a failing loop test points at the
loop rather than at model variance.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence

from cloakagent.core.errors import LLMError
from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext
from cloakagent.llm.base import LLMResult


class MockLLM:
    """Replays scripted proposals, or defers to a callable policy."""

    name = "mock"

    def __init__(
        self,
        script: Sequence[ActionProposal] | None = None,
        *,
        responder: Callable[[SanitizedContext], ActionProposal] | None = None,
        model: str = "mock-1",
        on_exhausted: ActionProposal | None = None,
    ) -> None:
        if script is None and responder is None:
            raise LLMError("MockLLM needs either a script or a responder.")
        self.script = list(script or [])
        self.responder = responder
        self.model = model
        # Default to aborting rather than looping: a test whose script ran out
        # should fail visibly, not spin.
        self.on_exhausted = on_exhausted or ActionProposal(
            action=ActionType.ABORT, reasoning="MockLLM script exhausted."
        )
        self.seen: list[SanitizedContext] = []
        self.payloads: list[str] = []

    def propose(self, context: SanitizedContext) -> LLMResult:
        started = time.perf_counter()
        self.seen.append(context)
        # Capture exactly what crossed, so a test can assert on the payload the
        # model actually received.
        self.payloads.append(context.render())

        if self.responder is not None:
            proposal = self.responder(context)
        elif self.script:
            proposal = self.script.pop(0)
        else:
            proposal = self.on_exhausted

        payload = self.payloads[-1]
        return LLMResult(
            proposal=proposal,
            model=self.model,
            input_tokens=max(1, len(payload) // 4),
            output_tokens=len(proposal.describe()) // 4 + 1,
            latency_ms=(time.perf_counter() - started) * 1000.0,
            raw_stop_reason="end_turn",
        )

    @property
    def calls(self) -> int:
        return len(self.seen)

    @property
    def last_payload(self) -> str:
        if not self.payloads:
            raise LLMError("MockLLM has not been called.")
        return self.payloads[-1]
