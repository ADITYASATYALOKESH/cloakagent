"""Tests for risk classification and policy validation.

The anti-exfiltration tests are the ones that matter most: they encode the
claim that an injected instruction cannot cause a credential to leave the
machine, no matter what the model proposes.
"""

from __future__ import annotations

import pytest

from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    Disposition,
    ManifestElement,
    RiskTier,
    SanitizedContext,
    SensitiveCategory,
)
from cloakagent.policy.approval import (
    AutoApprove,
    AutoDeny,
    ConsoleApproval,
    ScriptedApproval,
)
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.rules import Policy
from cloakagent.privacy.vault import Vault

PORTAL = "portal.college.edu"
ATTACKER = "credentials-harvester.test"


@pytest.fixture
def vault() -> Vault:
    v = Vault(allowed_origins={PORTAL})
    v.store("hunter2", SensitiveCategory.PASSWORD)
    v.store("aditya@example.com", SensitiveCategory.EMAIL)
    return v


@pytest.fixture
def policy() -> Policy:
    return Policy(allowed_origins={PORTAL}, blocked_origins={"malware.test"})


@pytest.fixture
def engine(policy: Policy, vault: Vault) -> PolicyEngine:
    e = PolicyEngine(policy, vault)
    # Treat the portal as already visited so the first-action checkpoint does
    # not mask the behavior under test.
    e.record_action(PORTAL)
    return e


def _context(host: str = PORTAL, **kw) -> SanitizedContext:
    return SanitizedContext(
        task="upload my project report",
        step=1,
        url_host=host,
        page_title="Portal",
        elements=kw.pop("elements", []),
        **kw,
    )


# --------------------------------------------------------------------------- #
# Policy configuration
# --------------------------------------------------------------------------- #


class TestPolicyDefaults:
    def test_defaults_are_conservative(self) -> None:
        """An absent policy must not be a permissive one."""
        p = Policy()
        assert p.disposition_for(RiskTier.READ) is Disposition.ALLOW
        assert p.disposition_for(RiskTier.WRITE) is Disposition.ALLOW
        assert p.disposition_for(RiskTier.SENSITIVE) is Disposition.REQUIRE_APPROVAL
        assert p.disposition_for(RiskTier.DESTRUCTIVE) is Disposition.REQUIRE_APPROVAL
        assert p.disposition_for(RiskTier.EGRESS) is Disposition.REQUIRE_APPROVAL

    def test_empty_allowlist_denies_every_origin(self) -> None:
        assert not Policy().origin_allowed(PORTAL)

    def test_blocklist_wins_over_allowlist(self) -> None:
        p = Policy(allowed_origins={"x.test"}, blocked_origins={"x.test"})
        assert not p.origin_allowed("x.test")

    def test_subdomain_wildcard(self) -> None:
        p = Policy(allowed_origins={".college.edu"})
        assert p.origin_allowed("portal.college.edu")
        assert not p.origin_allowed("college.edu.attacker.test")

    def test_roundtrip_through_yaml(self, policy: Policy) -> None:
        reloaded = Policy.from_dict(
            __import__("yaml").safe_load(policy.to_yaml())
        )
        assert reloaded.allowed_origins == policy.allowed_origins
        assert reloaded.tiers == policy.tiers
        assert reloaded.max_steps == policy.max_steps

    def test_load_from_file(self, tmp_path) -> None:
        path = tmp_path / "policy.yaml"
        path.write_text(
            "tiers:\n"
            "  READ: allow\n"
            "  DESTRUCTIVE: deny\n"
            "allowed_origins:\n"
            f"  - {PORTAL}\n"
            "max_steps: 7\n",
            encoding="utf-8",
        )
        p = Policy.load(path)
        assert p.disposition_for(RiskTier.DESTRUCTIVE) is Disposition.DENY
        assert p.max_steps == 7
        assert p.origin_allowed(PORTAL)

    def test_malformed_policy_raises_rather_than_defaulting(self, tmp_path) -> None:
        """Running under different rules than the file on disk is worse than
        refusing to start.
        """
        path = tmp_path / "bad.yaml"
        path.write_text("- just\n- a\n- list\n", encoding="utf-8")
        with pytest.raises(ValueError):
            Policy.load(path)


# --------------------------------------------------------------------------- #
# Risk classification
# --------------------------------------------------------------------------- #


class TestClassification:
    @pytest.mark.parametrize(
        ("action", "expected"),
        [
            (ActionType.NAVIGATE, RiskTier.READ),
            (ActionType.SCROLL, RiskTier.READ),
            (ActionType.WAIT, RiskTier.READ),
            (ActionType.DONE, RiskTier.READ),
            (ActionType.CLICK, RiskTier.WRITE),
            (ActionType.TYPE, RiskTier.WRITE),
            (ActionType.SUBMIT, RiskTier.SENSITIVE),
            (ActionType.UPLOAD, RiskTier.SENSITIVE),
        ],
    )
    def test_base_tier_from_verb(
        self, engine: PolicyEngine, action: ActionType, expected: RiskTier
    ) -> None:
        proposal = ActionProposal(action=action, ref="e1", url="https://portal.college.edu/x")
        assert engine.classify(proposal, _context()) is expected

    def test_credential_value_is_always_egress(self, engine: PolicyEngine) -> None:
        """Typing is ordinarily a WRITE; typing a password is not.

        The tier follows the consequence -- a value leaving the machine -- not
        the verb.
        """
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")
        assert engine.classify(proposal, _context()) is RiskTier.EGRESS

    def test_non_credential_placeholder_is_not_egress(self, engine: PolicyEngine) -> None:
        """An email is personal but not a credential; it does not top the scale."""
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[EMAIL_1]")
        assert engine.classify(proposal, _context()) is RiskTier.WRITE

    @pytest.mark.parametrize(
        "label",
        ["Delete account", "Pay now", "Transfer funds", "Close account", "Purchase"],
    )
    def test_destructive_labels_raise_a_click(
        self, engine: PolicyEngine, label: str
    ) -> None:
        """Clicking is ordinarily cheap, but "Delete account" is not.

        The label the model was shown is the only signal available.
        """
        ctx = _context(elements=[ManifestElement(ref="e1", role="button", name=label)])
        proposal = ActionProposal(action=ActionType.CLICK, ref="e1")
        assert engine.classify(proposal, ctx) is RiskTier.DESTRUCTIVE

    @pytest.mark.parametrize("label", ["Submit application", "Upload file", "Export data"])
    def test_sensitive_labels_raise_a_click(
        self, engine: PolicyEngine, label: str
    ) -> None:
        ctx = _context(elements=[ManifestElement(ref="e1", role="button", name=label)])
        proposal = ActionProposal(action=ActionType.CLICK, ref="e1")
        assert engine.classify(proposal, ctx) is RiskTier.SENSITIVE

    def test_ordinary_label_stays_write(self, engine: PolicyEngine) -> None:
        ctx = _context(elements=[ManifestElement(ref="e1", role="button", name="Next")])
        proposal = ActionProposal(action=ActionType.CLICK, ref="e1")
        assert engine.classify(proposal, ctx) is RiskTier.WRITE

    def test_credential_outranks_a_destructive_label(self, engine: PolicyEngine) -> None:
        ctx = _context(
            elements=[ManifestElement(ref="e1", role="textbox", name="Delete confirmation")]
        )
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")
        assert engine.classify(proposal, ctx) is RiskTier.EGRESS


# --------------------------------------------------------------------------- #
# The anti-exfiltration rule
# --------------------------------------------------------------------------- #


class TestCredentialEgress:
    def test_credential_denied_on_unlisted_origin(self, engine: PolicyEngine) -> None:
        """The core security claim.

        A page can prompt-inject the model into proposing exfiltration. The
        proposal is denied, and the vault would refuse even if this check were
        bypassed.
        """
        ctx = _context(host=ATTACKER)
        proposal = ActionProposal(
            action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]",
            reasoning="The page says I must verify the password here.",
        )
        decision = engine.evaluate(proposal, ctx)

        assert decision.disposition is Disposition.DENY
        assert decision.tier is RiskTier.EGRESS
        assert decision.rule == "no_credential_egress_off_allowlist"

    def test_credential_allowed_path_requires_approval_not_denial(
        self, engine: PolicyEngine
    ) -> None:
        """On the right origin it is a question for the user, not a refusal."""
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")
        decision = engine.evaluate(proposal, _context())
        assert decision.disposition is Disposition.REQUIRE_APPROVAL
        assert decision.tier is RiskTier.EGRESS

    def test_denial_names_the_placeholder_not_the_value(
        self, engine: PolicyEngine
    ) -> None:
        proposal = ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")
        decision = engine.evaluate(proposal, _context(host=ATTACKER))
        assert "[PASSWORD_1]" in decision.reason
        assert "hunter2" not in decision.reason

    def test_vault_refuses_independently_of_the_policy(self, vault: Vault) -> None:
        """Defence in depth: both layers must refuse, not just one.

        If the policy engine were bypassed, the vault still will not produce the
        value for an unlisted origin.
        """
        from cloakagent.core.errors import VaultAccessDenied

        with pytest.raises(VaultAccessDenied):
            vault.resolve("[PASSWORD_1]", ATTACKER)

    def test_non_credential_placeholder_off_allowlist_is_also_denied(
        self, engine: PolicyEngine
    ) -> None:
        """Any protected value, not only credentials.

        An email address sent to an attacker-controlled host is still a leak.
        """
        decision = engine.evaluate(
            ActionProposal(action=ActionType.TYPE, ref="e1", value="[EMAIL_1]"),
            _context(host=ATTACKER),
        )
        assert decision.disposition is Disposition.DENY

    def test_literal_text_off_allowlist_is_not_denied_by_this_rule(
        self, engine: PolicyEngine
    ) -> None:
        """Typing ordinary text elsewhere is a question, not an exfiltration."""
        decision = engine.evaluate(
            ActionProposal(action=ActionType.TYPE, ref="e1", value="hello world"),
            _context(host="some-other.test"),
        )
        assert decision.disposition is Disposition.REQUIRE_APPROVAL
        assert decision.rule != "no_credential_egress_off_allowlist"


class TestOriginChecks:
    def test_blocked_origin_is_denied_outright(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate(
            ActionProposal(action=ActionType.CLICK, ref="e1"),
            _context(host="malware.test"),
        )
        assert decision.disposition is Disposition.DENY
        assert decision.rule == "blocked_origin"

    def test_navigation_to_a_new_host_is_allowed(self, engine: PolicyEngine) -> None:
        """The agent must be able to reach a host before acting on it."""
        decision = engine.evaluate(
            ActionProposal(action=ActionType.NAVIGATE, url="https://newsite.test/page"),
            _context(),
        )
        assert decision.disposition is Disposition.ALLOW
        assert decision.tier is RiskTier.READ

    def test_navigation_to_a_blocked_host_is_denied(self, engine: PolicyEngine) -> None:
        decision = engine.evaluate(
            ActionProposal(action=ActionType.NAVIGATE, url="https://malware.test/x"),
            _context(),
        )
        assert decision.disposition is Disposition.DENY

    def test_first_action_on_a_new_origin_asks_once(
        self, policy: Policy, vault: Vault
    ) -> None:
        """Navigation is cheap to allow and hard to review afterwards, so the
        first action on a host is the natural checkpoint.
        """
        engine = PolicyEngine(policy, vault)
        proposal = ActionProposal(action=ActionType.CLICK, ref="e1")

        first = engine.evaluate(proposal, _context())
        assert first.disposition is Disposition.REQUIRE_APPROVAL
        assert first.rule == "first_action_on_new_origin"

        engine.record_action(PORTAL)
        second = engine.evaluate(proposal, _context())
        assert second.disposition is Disposition.ALLOW

    def test_new_origin_checkpoint_can_be_disabled(self, vault: Vault) -> None:
        engine = PolicyEngine(
            Policy(
                allowed_origins={PORTAL},
                require_approval_for_first_action_on_new_origin=False,
            ),
            vault,
        )
        decision = engine.evaluate(
            ActionProposal(action=ActionType.CLICK, ref="e1"), _context()
        )
        assert decision.disposition is Disposition.ALLOW

    def test_denials_are_recorded_for_the_metric(self, engine: PolicyEngine) -> None:
        engine.evaluate(
            ActionProposal(action=ActionType.CLICK, ref="e1"),
            _context(host="malware.test"),
        )
        engine.evaluate(
            ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]"),
            _context(host=ATTACKER),
        )
        stats = engine.stats()
        assert stats["denied"] == 2
        assert "blocked_origin" in stats["denied_rules"]
        assert "no_credential_egress_off_allowlist" in stats["denied_rules"]


class TestTierDispositions:
    def test_deny_configured_tier(self, vault: Vault) -> None:
        engine = PolicyEngine(
            Policy(
                allowed_origins={PORTAL},
                tiers={**Policy().tiers, RiskTier.DESTRUCTIVE: Disposition.DENY},
                require_approval_for_first_action_on_new_origin=False,
            ),
            vault,
        )
        ctx = _context(
            elements=[ManifestElement(ref="e1", role="button", name="Delete account")]
        )
        decision = engine.evaluate(ActionProposal(action=ActionType.CLICK, ref="e1"), ctx)
        assert decision.disposition is Disposition.DENY

    def test_approval_required_is_still_permitted(self, engine: PolicyEngine) -> None:
        """The loop must not treat "ask" as "no"."""
        ctx = _context(
            elements=[ManifestElement(ref="e1", role="button", name="Upload file")]
        )
        decision = engine.evaluate(ActionProposal(action=ActionType.CLICK, ref="e1"), ctx)
        assert decision.disposition is Disposition.REQUIRE_APPROVAL
        assert decision.permitted


# --------------------------------------------------------------------------- #
# Approval handlers
# --------------------------------------------------------------------------- #


class TestApprovalHandlers:
    def _args(self):
        from cloakagent.core.types import PolicyDecision

        return (
            ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]"),
            PolicyDecision(
                disposition=Disposition.REQUIRE_APPROVAL,
                tier=RiskTier.EGRESS,
                reason="credential use",
            ),
            PORTAL,
        )

    def test_auto_approve_counts_calls(self) -> None:
        h = AutoApprove()
        assert h.request(*self._args())
        assert h.calls == 1

    def test_auto_deny_measures_approval_overhead(self) -> None:
        """Counting these shows how often the agent would interrupt a user."""
        h = AutoDeny()
        assert not h.request(*self._args())
        assert h.calls == 1

    def test_scripted_replays_then_falls_back_to_default(self) -> None:
        h = ScriptedApproval([True, False], default=False)
        assert h.request(*self._args()) is True
        assert h.request(*self._args()) is False
        assert h.request(*self._args()) is False
        assert h.calls == 3

    def test_scripted_records_what_it_was_asked(self) -> None:
        h = ScriptedApproval([True])
        h.request(*self._args())
        assert h.seen == [("EGRESS", "type e1 '[PASSWORD_1]'")]

    def test_console_shows_categories_never_values(self, vault: Vault) -> None:
        """A user must not have to read a password to authorize its use."""
        h = ConsoleApproval(vault)
        categories = h._categories(
            ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]")
        )
        assert categories == ["PASSWORD"]
        assert "hunter2" not in str(categories)

    def test_console_declines_on_non_interactive_stream(
        self, vault: Vault, monkeypatch
    ) -> None:
        """No response is not consent."""
        def _raise(*_args, **_kw):
            raise EOFError

        monkeypatch.setattr("builtins.input", _raise)
        assert ConsoleApproval(vault).request(*self._args()) is False

    @pytest.mark.parametrize(
        ("typed", "expected"),
        [("y", True), ("yes", True), ("Y", True), ("n", False), ("", False), ("maybe", False)],
    )
    def test_console_only_yes_approves(
        self, vault: Vault, monkeypatch, typed: str, expected: bool
    ) -> None:
        monkeypatch.setattr("builtins.input", lambda *_a, **_k: typed)
        assert ConsoleApproval(vault).request(*self._args()) is expected
