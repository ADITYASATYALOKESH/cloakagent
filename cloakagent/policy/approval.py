"""User approval for actions the policy will not auto-allow.

The prompt shows the risk tier, the action, the target origin, and the
*categories* of any protected values involved -- never the resolved values. A
user should never have to read a password in order to authorize its use.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from cloakagent.core.types import (
    ActionProposal,
    PolicyDecision,
    RiskTier,
    SensitiveCategory,
    one_line,
)
from cloakagent.privacy.vault import Vault


@runtime_checkable
class ApprovalHandler(Protocol):
    """Asks the user to authorize an action."""

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        """Return True to proceed, False to decline."""
        ...


class AutoApprove:
    """Approves everything. For unattended evaluation runs only.

    Named explicitly so an evaluation that removes the human from the loop is a
    visible choice in the configuration rather than an accident. The audit log
    records the handler in use on every approval event.
    """

    name = "auto-approve"

    def __init__(self) -> None:
        self.calls = 0

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        self.calls += 1
        return True


class AutoDeny:
    """Declines everything. Used to measure the approval-overhead metric.

    Counting how often this fires shows how much the agent *would* have needed
    to interrupt the user, without a human sitting through the run.
    """

    name = "auto-deny"

    def __init__(self) -> None:
        self.calls = 0

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        self.calls += 1
        return False


class ScriptedApproval:
    """Replays a fixed sequence of decisions. For deterministic tests."""

    name = "scripted"

    def __init__(self, answers: list[bool], *, default: bool = False) -> None:
        self.answers = list(answers)
        self.default = default
        self.calls = 0
        self.seen: list[tuple[str, str]] = []

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        self.seen.append((str(decision.tier), proposal.describe()))
        self.calls += 1
        if self.answers:
            return self.answers.pop(0)
        return self.default


class ConsoleApproval:
    """Interactive terminal prompt."""

    name = "console"

    def __init__(self, vault: Vault | None = None, *, offer_remember: bool = True) -> None:
        self.vault = vault
        self.calls = 0
        self.offer_remember = offer_remember
        self.last_scope = "once"
        """`once`, `session` or `day`: how widely the last approval applies.

        Read by `RememberingApproval`, which turns a wider answer into a grant.
        """

    def request(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> bool:
        self.calls += 1
        self.last_scope = "once"
        self._render(proposal, decision, origin)
        # Destructive actions are asked about every time; never offer to
        # remember them.
        rememberable = self.offer_remember and not decision.always_ask and decision.tier in (
            RiskTier.WRITE, RiskTier.SENSITIVE, RiskTier.EGRESS
        )
        question = (
            "    Allow? [y] once  [s] this session  [d] 24h on this origin  [N] no: "
            if rememberable
            else "    Allow this action? [y/N] "
        )
        try:
            answer = input(question).strip().lower()
        except (EOFError, KeyboardInterrupt):
            # A non-interactive stream or an interrupt is not consent.
            print("    No response -- declining.")
            return False
        if rememberable and answer in {"s", "session"}:
            self.last_scope = "session"
            return True
        if rememberable and answer in {"d", "day"}:
            self.last_scope = "day"
            return True
        return answer in {"y", "yes"}

    def _render(
        self, proposal: ActionProposal, decision: PolicyDecision, origin: str
    ) -> None:
        categories = self._categories(proposal)
        try:
            from rich.console import Console
            from rich.markup import escape
            from rich.panel import Panel

            def safe(text: str) -> str:
                # Page and model text: one line, no control codes, no markup.
                return escape(one_line(text))

            console = Console()
            lines = [
                f"[bold]Action[/bold]    {safe(proposal.describe())}",
                f"[bold]Origin[/bold]    {safe(origin) or '(unknown)'}",
                f"[bold]Risk[/bold]      {decision.tier}",
                f"[bold]Reason[/bold]    {safe(decision.reason)}",
            ]
            if decision.target:
                lines.insert(1, f"[bold]Into[/bold]      {safe(decision.target)}")
            if categories:
                lines.append(
                    f"[bold]Protected[/bold] {', '.join(categories)} "
                    f"[dim](values stay local and are not shown)[/dim]"
                )
            if proposal.reasoning:
                lines.append(f"[bold]Model[/bold]     {safe(proposal.reasoning)}")
            console.print(
                Panel("\n".join(lines), title="Approval required", border_style="yellow")
            )
        except ImportError:  # pragma: no cover
            print("\n--- Approval required ---")
            print(f"  Action:    {proposal.describe()}")
            print(f"  Into:      {one_line(decision.target)}")
            print(f"  Origin:    {origin or '(unknown)'}")
            print(f"  Risk:      {decision.tier}")
            print(f"  Reason:    {decision.reason}")
            if categories:
                print(f"  Protected: {', '.join(categories)} (values not shown)")

    def _categories(self, proposal: ActionProposal) -> list[str]:
        """Categories of protected values this action would restore.

        Returns category names, never values -- the point of the prompt is to
        authorize the *use* of a secret without displaying it.
        """
        if self.vault is None or not proposal.value:
            return []
        found: list[str] = []
        for placeholder in self.vault.placeholders_in(proposal.value):
            category: SensitiveCategory | None = self.vault.category_of(placeholder)
            if category is not None:
                found.append(str(category))
        return sorted(set(found))
