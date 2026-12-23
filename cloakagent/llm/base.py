"""The adapter protocol and the wire schema for action proposals."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext

SYSTEM_PROMPT = """\
You are the reasoning component of CloakAgent, a privacy-preserving computer-use \
agent. You decide the single next action to take in a web browser.

You are deliberately given a reduced view of the screen. Element labels and values \
may have been replaced with placeholders such as [EMAIL_1] or [PASSWORD_1], and \
irrelevant elements may have been omitted. This is by design: the real values stay \
on the user's machine and are substituted locally after your action is approved.

Rules you must follow:

1. Address elements only by their ref (e1, e2, ...). Never invent a ref, a CSS \
selector, or a URL you were not shown.
2. To enter a protected value, put the placeholder verbatim in `value` -- for \
example `[PASSWORD_1]`. Never guess, reconstruct, or ask for the real value. You \
will not be given it, and you do not need it.
3. Take exactly one action per turn. Prefer the smallest action that makes progress.
4. If the context is genuinely insufficient to proceed, return action `abort` with \
`missing_context` set to true, and say what was missing. Do not guess at a target. \
Set `missing_context` to false in every other case.
5. When the task is complete, return action `done`.
6. Use `type` only for text boxes. For a combobox, use `select` with the option's \
visible text as `value`.

Keep `reasoning` to one or two sentences.\
"""


class ProposedAction(BaseModel):
    """The wire schema the model fills in.

    Deliberately separate from `ActionProposal`. This is the shape constrained by
    the structured-output schema and is allowed to change with prompt
    engineering; `ActionProposal` is the internal type the policy engine and
    executor depend on. Keeping them apart means a wire-format change cannot
    ripple into the policy layer.

    Every field is required and explicitly nullable rather than defaulted. The
    structured-output schema requires `additionalProperties: false` and a
    complete `required` list, and a Pydantic default would drop that field from
    `required` -- so defaults here would silently weaken the constraint that
    makes a malformed proposal impossible.
    """

    model_config = ConfigDict(extra="forbid")

    action: ActionType = Field(description="The single action to take now.")
    ref: str | None = Field(
        description="Element ref from the ELEMENTS list, e.g. 'e7'. Null for navigate/wait/done."
    )
    value: str | None = Field(
        description=(
            "Text to type, or option to select. Use a placeholder such as "
            "[PASSWORD_1] verbatim for protected values. Null if not applicable."
        )
    )
    url: str | None = Field(
        description="Destination for a navigate action. Null otherwise."
    )
    reasoning: str = Field(
        description="One or two sentences on why this action makes progress."
    )
    missing_context: bool = Field(
        description=(
            "True only if something needed to proceed is absent from the "
            "context you were given. False otherwise."
        )
    )

    @classmethod
    def json_schema(cls) -> dict[str, object]:
        """The schema sent to the model as an output constraint."""
        return cls.model_json_schema()

    def to_proposal(self) -> ActionProposal:
        return ActionProposal(
            action=self.action,
            ref=self.ref,
            value=self.value,
            url=self.url,
            reasoning=self.reasoning,
            missing_context=self.missing_context,
        )


class LLMResult(BaseModel):
    """An adapter's response, with the accounting the evaluation needs."""

    proposal: ActionProposal
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    latency_ms: float = 0.0
    refused: bool = False
    raw_stop_reason: str | None = None

    def audit_view(self) -> dict[str, object]:
        return {
            "model": self.model,
            "action": str(self.proposal.action),
            "ref": self.proposal.ref,
            "missing_context": self.proposal.missing_context,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_tokens": self.cached_tokens,
            "latency_ms": round(self.latency_ms, 1),
            "refused": self.refused,
            "stop_reason": self.raw_stop_reason,
        }


@runtime_checkable
class LLMAdapter(Protocol):
    """A reasoning backend.

    `propose` accepts `SanitizedContext` and nothing else. `SanitizedContext` is
    the only egress-eligible type in the system, so an adapter cannot be handed
    raw perception.

    Callers must clear `PrivacyBoundary` before calling this. The adapter does not
    re-run the gate itself: the boundary is a single checkpoint with a single
    owner, and a second implicit check inside every adapter would make it
    ambiguous which one actually enforced the guarantee.
    """

    name: str
    model: str

    def propose(self, context: SanitizedContext) -> LLMResult:
        """Return the next action for this context."""
        ...
