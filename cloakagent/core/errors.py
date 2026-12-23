"""CloakAgent exception hierarchy.

Every exception here represents a fail-closed outcome: the system refuses to act
rather than acting with reduced privacy guarantees.
"""

from __future__ import annotations


class CloakAgentError(Exception):
    """Base class for all CloakAgent failures."""


class BoundaryViolation(CloakAgentError):
    """Raised when an outbound payload failed the egress re-scan.

    Carries the detected *categories* only. The offending values are
    deliberately excluded so that the exception itself, which will be logged and
    may appear in a traceback, cannot become a leak channel.
    """

    def __init__(self, categories: list[str], stage: str = "egress") -> None:
        self.categories = categories
        self.stage = stage
        super().__init__(
            f"Egress blocked at {stage}: sanitized context still contained "
            f"{len(categories)} sensitive item(s) of category "
            f"{sorted(set(categories))}. Nothing was transmitted."
        )


class RawEgressAttempt(CloakAgentError):
    """Raised when an object marked never-egress was passed to the boundary.

    This is a programming error rather than a detection failure: something tried
    to send a RawObservation (or similar) directly to the model.
    """

    def __init__(self, type_name: str) -> None:
        self.type_name = type_name
        super().__init__(
            f"{type_name} is marked never-egress and cannot cross the privacy "
            f"boundary. Sanitize it into a SanitizedContext first."
        )


class VaultAccessDenied(CloakAgentError):
    """Raised when placeholder resolution was refused.

    The dominant cause is an origin that is not on the policy allowlist, which is
    the anti-exfiltration rule doing its job.
    """


class VaultError(CloakAgentError):
    """Raised on vault corruption, decryption failure, or unknown placeholder."""


class PolicyDenied(CloakAgentError):
    """Raised when the policy engine refused a proposed action outright."""

    def __init__(self, reason: str, tier: str, rule: str | None = None) -> None:
        self.reason = reason
        self.tier = tier
        self.rule = rule
        super().__init__(f"Action denied [{tier}]: {reason}")


class ApprovalDenied(CloakAgentError):
    """Raised when the user declined an action that required approval."""


class StepBudgetExhausted(CloakAgentError):
    """Raised when the agent used its allotted steps without completing the task."""


class StaleElementRef(CloakAgentError):
    """Raised when a proposal referenced an element ref that is no longer valid.

    The executor refuses to guess at a replacement target; the loop re-observes.
    """

    def __init__(self, ref: str) -> None:
        self.ref = ref
        super().__init__(
            f"Element ref {ref!r} is not valid for the current observation. "
            f"Re-observing rather than guessing a target."
        )


class PerceptionError(CloakAgentError):
    """Raised when the browser could not be observed."""


class ExecutionError(CloakAgentError):
    """Raised when a validated action failed to execute."""


class LLMError(CloakAgentError):
    """Raised when the reasoning backend failed or returned an unusable proposal."""


class LLMOutputError(LLMError):
    """The model answered, but with something that is not a usable proposal.

    Kept apart from a plain `LLMError` (timeout, rate limit, no server) because
    evaluation must score them differently: this one is the model's failure,
    the other says nothing about the model at all.
    """
