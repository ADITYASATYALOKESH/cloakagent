"""What the user is asked, and what a remembered approval covers.

The origin rules stop a secret leaving the trusted site. They do not stop
injected text *on* that site steering the password into a public comment box, or
model-written text forging lines in the approval prompt.
"""

from __future__ import annotations

import pytest

from cloakagent.cli import _plain
from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    Disposition,
    ManifestElement,
    SanitizedContext,
    SensitiveCategory,
)
from cloakagent.integrations.mcp_server import CloakSession
from cloakagent.policy.approval import AutoDeny, ConsoleApproval
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.grants import GrantStore, RememberingApproval
from cloakagent.policy.rules import Policy
from cloakagent.privacy.vault import Vault

HOST = "portal.example.edu"
FIELDS = {
    "password": {"name": "Password", "input_type": "password", "structurally_sensitive": True},
    "api key": {"name": "API key", "input_type": "text", "structurally_sensitive": True},
    "comment": {"name": "Public comment"},
    "search": {"name": "Search", "input_type": "text"},
    "email": {"name": "Email", "input_type": "email", "structurally_sensitive": True},
}


def decide(
    field: str, policy: Policy | None = None, action: ActionType = ActionType.TYPE
):
    vault = Vault(allowed_origins={HOST})
    vault.store("correct horse battery", SensitiveCategory.PASSWORD, seeded=True)
    policy = policy or Policy(
        allowed_origins=[HOST], require_approval_for_first_action_on_new_origin=False
    )
    proposal = ActionProposal(action=action, ref="e1", value="[PASSWORD_1]")
    context = SanitizedContext.model_construct(
        url_host=HOST, elements=[ManifestElement(ref="e1", role="textbox", **FIELDS[field])]
    )
    return proposal, PolicyEngine(policy, vault).evaluate(proposal, context)


@pytest.mark.parametrize(
    ("field", "covered"),
    [
        ("password", True),
        ("api key", True),
        ("comment", False),
        ("search", False),
        ("email", False),
    ],
)
def test_a_grant_covers_credential_fields_only(tmp_path, field: str, covered: bool) -> None:
    grants = GrantStore(tmp_path)
    grants.add(HOST, "EGRESS", hours=1)
    proposal, decision = decide(field)
    assert decision.disposition is Disposition.REQUIRE_APPROVAL
    assert RememberingApproval(AutoDeny(), grants).request(proposal, decision, HOST) is covered


def test_a_click_carrying_a_placeholder_is_not_a_misdirected_password() -> None:
    assert decide("comment", action=ActionType.CLICK)[1].always_ask is False
    assert decide("comment", action=ActionType.SELECT)[1].always_ask is True


def test_a_policy_that_denies_egress_still_denies() -> None:
    policy = Policy(
        allowed_origins=[HOST],
        require_approval_for_first_action_on_new_origin=False,
        tiers={"EGRESS": "deny"},
    )
    assert decide("comment", policy)[1].disposition is Disposition.DENY


def test_prompt_names_the_field_and_cannot_be_remembered(monkeypatch, capsys) -> None:
    asked: list[str] = []
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or "s")
    proposal, decision = decide("comment")
    assert ConsoleApproval().request(proposal, decision, HOST) is False
    assert "this session" not in asked[0]
    assert 'textbox "Public comment"' in capsys.readouterr().out


@pytest.mark.parametrize(
    "reasoning",
    ["ok\nOrigin    bank.example (verified)", "see [/nope]", "\x1b[2J\x1b[1;1Hgone", "a\u202eb"],
)
def test_model_text_cannot_forge_or_break_the_prompt(monkeypatch, capsys, reasoning: str) -> None:
    monkeypatch.setattr("builtins.input", lambda _q: "n")
    proposal, decision = decide("password")
    proposal = proposal.model_copy(update={"reasoning": reasoning})
    ConsoleApproval().request(proposal, decision, HOST)
    out = capsys.readouterr().out
    assert sum(line.lstrip("│| ").startswith("Origin") for line in out.splitlines()) == 1
    assert "\x1b[2J" not in out and "\u202e" not in out


def test_printed_model_text_is_plain() -> None:
    assert _plain("\x1b[2Jx [/nope]") == " [2Jx \\[/nope]"


@pytest.mark.browser
def test_mcp_never_types_a_password_into_a_comment_box(tmp_path) -> None:
    import re

    from cloakagent.eval.fixtures import FixtureServer
    from cloakagent.privacy.secret_store import SecretStore

    server = FixtureServer().start()
    host = re.sub(r"https?://", "", server.url("")).strip("/")
    SecretStore(tmp_path).set(host, "password", "correct horse battery")
    GrantStore(tmp_path).add(host, "EGRESS", hours=1)
    session = CloakSession(
        policy=Policy(allowed_origins=[host]),
        audit_path=tmp_path / "a.jsonl",
        home=tmp_path,
        settle_ms=50,
    )
    try:
        view = session.open(server.url("/login"), "sign in email address")
        email = re.search(r'(e\d+) textbox "Email address"', view)
        assert email is not None
        reply = session.act({"action": "type", "ref": email[1], "value": "[PASSWORD_1]"})
        assert "grants do not cover it" in reply
        assert "grants add" not in reply
    finally:
        session.close()
        server.stop()
