"""Tests for Jarvis browser navigation actions and sanitized tab awareness."""

from __future__ import annotations

from pathlib import Path

from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    Disposition,
    MinimizationStrategy,
    RiskTier,
    SanitizedContext,
)
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.rules import Policy
from cloakagent.privacy.vault import Vault
from cloakagent.server.app import BridgeService


def _ctx() -> SanitizedContext:
    return SanitizedContext(
        task="Navigate browser",
        step=1,
        url_host="portal.example.edu",
        page_title="Portal",
        open_tabs=["t1 (active): Portal (portal.example.edu)", "t2: Docs (docs.example.edu)"],
        strategy=MinimizationStrategy.TASK_RELEVANT_TEXT,
    )


def test_open_tabs_rendered_in_sanitized_context() -> None:
    rendered = _ctx().render()
    assert "OPEN TABS:" in rendered
    assert "t1 (active): Portal (portal.example.edu)" in rendered
    assert "t2: Docs (docs.example.edu)" in rendered


def test_navigation_and_tab_risk_tiers() -> None:
    policy = Policy(allowed_origins={"portal.example.edu"})
    engine = PolicyEngine(policy, Vault(allowed_origins={"portal.example.edu"}))
    ctx = _ctx()

    for action in (
        ActionType.GO_BACK,
        ActionType.GO_FORWARD,
        ActionType.RELOAD,
        ActionType.NEW_TAB,
        ActionType.SWITCH_TAB,
        ActionType.SEARCH_WEB,
    ):
        assert engine.classify(ActionProposal(action=action), ctx) is RiskTier.READ

    assert engine.classify(ActionProposal(action=ActionType.CLOSE_TAB), ctx) is RiskTier.WRITE


def test_new_tab_refuses_non_web_urls() -> None:
    policy = Policy(allowed_origins={"portal.example.edu"})
    engine = PolicyEngine(policy, Vault(allowed_origins={"portal.example.edu"}))
    ctx = _ctx()

    denied = engine.evaluate(
        ActionProposal(action=ActionType.NEW_TAB, url="file:///C:/Windows/System32/drivers/etc/hosts"),
        ctx,
    )
    assert denied.disposition is Disposition.DENY
    assert denied.rule == "not_a_web_url"

    allowed = engine.evaluate(
        ActionProposal(action=ActionType.NEW_TAB, url="https://github.com"),
        ctx,
    )
    assert allowed.disposition is Disposition.ALLOW


def test_bridge_cloaks_sensitive_data_in_tab_titles(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "allowed_origins:\n  - portal.example.edu\nblocked_origins: []\nmax_steps: 5\n",
        encoding="utf-8",
    )
    svc = BridgeService(
        policy_path=policy_path,
        home=tmp_path,
        audit_dir=tmp_path / "runs",
        token="test-token-0123456789abcdef0123456789",
    )
    svc.add_vault_secret(
        {
            "origin": "portal.example.edu",
            "name": "password",
            "category": "PASSWORD",
            "value": "TopSecretTabPass9!",
        }
    )

    out = svc.inspect_page(
        {
            "url": "https://portal.example.edu/home",
            "title": "Home",
            "dom_text": "Welcome",
            "elements": [],
            "tabs": [
                {
                    "ref": "t1",
                    "active": True,
                    "title": "Inbox alice@example.edu TopSecretTabPass9!",
                    "url": "https://mail.example.edu/inbox?token=should-never-appear",
                }
            ],
            "task": "Check open tabs",
        }
    )
    report = out["privacy_report"]
    assert report["boundary"]["passed"] is True
    payload = report["payload"]
    assert "alice@example.edu" not in payload
    assert "TopSecretTabPass9!" not in payload
    assert "should-never-appear" not in payload
    assert "mail.example.edu" in payload
    svc.close()
