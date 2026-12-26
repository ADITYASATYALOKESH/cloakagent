"""Risk classification and action validation.

The engine answers one question per proposed action: allow, ask, or deny. It
reads the proposal and the vault but never the raw page, so a policy decision
cannot be influenced by page content the user never saw.
"""

from __future__ import annotations

from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    Disposition,
    ManifestElement,
    PolicyDecision,
    RiskTier,
    SanitizedContext,
)
from cloakagent.policy.rules import Policy, is_web_url
from cloakagent.privacy.vault import Vault

# Base tier per action verb, before context raises it.
_BASE_TIER: dict[ActionType, RiskTier] = {
    ActionType.NAVIGATE: RiskTier.READ,
    ActionType.SCROLL: RiskTier.READ,
    ActionType.WAIT: RiskTier.READ,
    ActionType.GO_BACK: RiskTier.READ,
    ActionType.GO_FORWARD: RiskTier.READ,
    ActionType.RELOAD: RiskTier.READ,
    ActionType.NEW_TAB: RiskTier.READ,
    ActionType.SWITCH_TAB: RiskTier.READ,
    ActionType.SEARCH_WEB: RiskTier.READ,
    ActionType.DONE: RiskTier.READ,
    ActionType.ABORT: RiskTier.READ,
    ActionType.CLICK: RiskTier.WRITE,
    ActionType.TYPE: RiskTier.WRITE,
    ActionType.SELECT: RiskTier.WRITE,
    ActionType.PRESS: RiskTier.WRITE,
    ActionType.CLOSE_TAB: RiskTier.WRITE,
    ActionType.SUBMIT: RiskTier.SENSITIVE,
    ActionType.UPLOAD: RiskTier.SENSITIVE,
}

# The only verbs that put a proposal's `value` into the page. A model may attach
# a placeholder to a click, but nothing is restored.
_ENTERS_VALUE = frozenset({ActionType.TYPE, ActionType.SELECT})

# Element-label vocabulary that marks a click as destructive. Clicking is
# ordinarily a WRITE, but "Delete account" is not an ordinary click, and the
# only signal available is the label the model was shown.
_DESTRUCTIVE_LABELS = (
    "delete", "remove", "destroy", "erase", "wipe", "purge",
    "pay", "payment", "purchase", "buy", "checkout", "order now",
    "transfer", "send money", "withdraw",
    "deactivate", "close account", "cancel subscription",
    "publish", "post publicly", "share publicly",
)

_SENSITIVE_LABELS = (
    "submit", "upload", "download", "export", "send", "confirm", "apply",
    "save changes", "sign in", "log in", "continue",
)


class PolicyEngine:
    """Classifies and validates proposed actions."""

    def __init__(self, policy: Policy, vault: Vault) -> None:
        self.policy = policy
        self.vault = vault
        self._acted_origins: set[str] = set()
        self.denied: list[PolicyDecision] = []

    # -- classification ---------------------------------------------------- #

    def classify(self, proposal: ActionProposal, context: SanitizedContext) -> RiskTier:
        """Assign a risk tier, taking the highest that applies.

        Tier is derived from the verb and then raised by context. Resolving a
        credential is always the top tier regardless of the verb, because the
        consequence is the value leaving the machine.
        """
        tier = _BASE_TIER.get(proposal.action, RiskTier.SENSITIVE)

        # Typing a value that will resolve to a credential is EGRESS, whatever
        # the verb -- this is the only tier where a secret crosses out.
        if proposal.value and self.vault.holds_credential(proposal.value):
            return RiskTier.EGRESS

        label = self._label_for(proposal, context).lower()
        if label:
            if any(word in label for word in _DESTRUCTIVE_LABELS):
                return RiskTier.DESTRUCTIVE
            if any(word in label for word in _SENSITIVE_LABELS):
                tier = max(tier, RiskTier.SENSITIVE, key=_tier_rank)

        return tier

    @staticmethod
    def _label_for(proposal: ActionProposal, context: SanitizedContext) -> str:
        element = PolicyEngine._element_for(proposal, context)
        return element.name if element is not None else ""

    @staticmethod
    def _element_for(
        proposal: ActionProposal, context: SanitizedContext
    ) -> ManifestElement | None:
        if not proposal.ref:
            return None
        return next((el for el in context.elements if el.ref == proposal.ref), None)

    @classmethod
    def _target_for(cls, proposal: ActionProposal, context: SanitizedContext) -> str:
        element = cls._element_for(proposal, context)
        return f'{element.role} "{element.name}"' if element is not None else ""

    # -- validation -------------------------------------------------------- #

    def evaluate(
        self, proposal: ActionProposal, context: SanitizedContext
    ) -> PolicyDecision:
        """Decide whether `proposal` may proceed."""
        tier = self.classify(proposal, context)
        origin = self._target_origin(proposal, context)

        decision = (
            self._check_web_url(proposal, tier)
            or self._check_blocked_origin(tier, origin)
            or self._check_credential_origin(proposal, tier, origin)
            or self._check_allowed_origin(tier, origin)
            or self._check_credential_field(proposal, tier, context)
            or self._check_new_origin(tier, origin)
            or self._check_tier(tier)
        )

        target = self._target_for(proposal, context)
        if target:
            decision = decision.model_copy(update={"target": target})

        if decision.disposition is Disposition.DENY:
            self.denied.append(decision)
        return decision

    @staticmethod
    def _check_web_url(proposal: ActionProposal, tier: RiskTier) -> PolicyDecision | None:
        """Navigation is allowed anywhere on the web, and nowhere else."""
        if proposal.action is ActionType.NAVIGATE and not is_web_url(proposal.url or ""):
            return PolicyDecision(
                disposition=Disposition.DENY,
                tier=tier,
                reason="Only http and https addresses can be opened.",
                rule="not_a_web_url",
            )
        if (
            proposal.action is ActionType.NEW_TAB
            and proposal.url
            and not is_web_url(proposal.url)
        ):
            return PolicyDecision(
                disposition=Disposition.DENY,
                tier=tier,
                reason="Only http and https addresses can be opened in a new tab.",
                rule="not_a_web_url",
            )
        return None

    def _check_blocked_origin(self, tier: RiskTier, origin: str) -> PolicyDecision | None:
        if self.policy.origin_blocked(origin):
            return PolicyDecision(
                disposition=Disposition.DENY,
                tier=tier,
                reason=f"Origin {origin!r} is on the blocklist.",
                rule="blocked_origin",
            )
        return None

    def _check_credential_origin(
        self, proposal: ActionProposal, tier: RiskTier, origin: str
    ) -> PolicyDecision | None:
        """The anti-exfiltration rule.

        A protected value never resolves on a non-allowlisted origin. The model
        may propose it after reading an injected instruction; this denies it, and
        the vault would refuse even if this check were somehow bypassed. Defence
        in depth is deliberate: this is the one place the design assumes an
        actively adversarial page rather than incidental exposure.
        """
        if not proposal.value:
            return None
        placeholders = self.vault.placeholders_in(proposal.value)
        if not placeholders:
            return None

        if not self.policy.origin_allowed(origin):
            return PolicyDecision(
                disposition=Disposition.DENY,
                tier=RiskTier.EGRESS,
                reason=(
                    f"Refusing to restore {', '.join(placeholders)} on {origin!r}: "
                    f"a protected value is never resolved for an origin outside "
                    f"the policy allowlist."
                ),
                rule="no_credential_egress_off_allowlist",
            )

        unbound = [p for p in placeholders if not self.vault.binding_allows(p, origin)]
        if unbound:
            return PolicyDecision(
                disposition=Disposition.DENY,
                tier=RiskTier.EGRESS,
                reason=(
                    f"Refusing to restore {', '.join(unbound)} on {origin!r}: "
                    f"that value is bound to a different origin."
                ),
                rule="secret_not_bound_to_origin",
            )
        return None

    def _check_allowed_origin(self, tier: RiskTier, origin: str) -> PolicyDecision | None:
        # READ-tier actions are permitted anywhere: the agent must be able to
        # navigate to a host before that host can be on its allowlist.
        if tier is RiskTier.READ:
            return None
        if not self.policy.origin_allowed(origin):
            return PolicyDecision(
                disposition=Disposition.REQUIRE_APPROVAL,
                tier=tier,
                reason=(
                    f"{origin!r} is not on the allowlist; confirm before acting on it."
                ),
                rule="unlisted_origin",
            )
        return None

    def _check_credential_field(
        self, proposal: ActionProposal, tier: RiskTier, context: SanitizedContext
    ) -> PolicyDecision | None:
        """A credential headed for an ordinary field is always asked about.

        The origin rules cannot help when the injected text sits on the trusted
        site itself: a forum post asking for the password in a public reply. A
        grant means "fill my password here", not "in any box on this site".
        """
        if tier is not RiskTier.EGRESS or proposal.action not in _ENTERS_VALUE:
            return None
        if self.policy.disposition_for(tier) is Disposition.DENY:
            return None  # the stricter answer stands
        element = self._element_for(proposal, context)
        if element is not None and (
            element.input_type == "password"
            or (
                element.structurally_sensitive
                and element.input_type not in {"email", "tel", "search", "url"}
            )
        ):
            return None
        return PolicyDecision(
            disposition=Disposition.REQUIRE_APPROVAL,
            tier=tier,
            reason="This field is not a password or credential field.",
            rule="credential_in_ordinary_field",
            always_ask=True,
        )

    def _check_new_origin(self, tier: RiskTier, origin: str) -> PolicyDecision | None:
        if not self.policy.require_approval_for_first_action_on_new_origin:
            return None
        if tier is RiskTier.READ or origin in self._acted_origins:
            return None
        return PolicyDecision(
            disposition=Disposition.REQUIRE_APPROVAL,
            tier=tier,
            reason=f"First action on {origin!r} this session.",
            rule="first_action_on_new_origin",
        )

    def _check_tier(self, tier: RiskTier) -> PolicyDecision:
        disposition = self.policy.disposition_for(tier)
        return PolicyDecision(
            disposition=disposition,
            tier=tier,
            reason=f"Tier {tier} is configured as {disposition}.",
            rule=f"tier:{tier}",
        )

    @staticmethod
    def _target_origin(proposal: ActionProposal, context: SanitizedContext) -> str:
        """Where this action takes effect.

        A navigate targets its destination; everything else targets the page the
        agent is already on.
        """
        if proposal.action in (ActionType.NAVIGATE, ActionType.NEW_TAB) and proposal.url:
            from urllib.parse import urlparse

            return urlparse(proposal.url).netloc.lower()
        if proposal.action is ActionType.SEARCH_WEB:
            return "www.google.com"
        return context.url_host.lower()

    # -- bookkeeping ------------------------------------------------------- #

    def record_action(self, origin: str) -> None:
        """Note that an action was executed on `origin`.

        Called by the loop after execution so the new-origin checkpoint fires
        once per host rather than on every step.
        """
        if origin:
            self._acted_origins.add(origin.lower())

    def stats(self) -> dict[str, object]:
        return {
            "denied": len(self.denied),
            "denied_rules": sorted({d.rule or "" for d in self.denied}),
            "origins_acted_on": sorted(self._acted_origins),
        }


_TIER_ORDER = [
    RiskTier.READ,
    RiskTier.WRITE,
    RiskTier.SENSITIVE,
    RiskTier.DESTRUCTIVE,
    RiskTier.EGRESS,
]


def _tier_rank(tier: RiskTier) -> int:
    return _TIER_ORDER.index(tier)
