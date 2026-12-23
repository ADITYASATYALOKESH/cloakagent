"""Navigation reaches the web only, never the user's disk.

`navigate` is a READ action and needs no approval. Before this rule a model, or
a page steering it, could open `file:///...` and receive the contents.
"""

from __future__ import annotations

import pytest

from cloakagent.core.errors import PerceptionError
from cloakagent.core.types import ActionProposal, ActionType, Disposition, SanitizedContext
from cloakagent.perception.browser import BrowserObserver
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.rules import Policy, is_web_url
from cloakagent.privacy.vault import Vault

NOT_WEB = [
    "file:///C:/Windows/win.ini",
    " FILE:///C:/Windows/win.ini",
    "\tfile:///etc/passwd",
    "view-source:file:///etc/passwd",
    "data:text/html,<h1>x</h1>",
    "javascript:alert(1)",
    "chrome://version",
    "about:blank",
    "http:///no-host",
    "",
]


@pytest.mark.parametrize("url", NOT_WEB)
def test_policy_denies_anything_but_web_urls(url: str) -> None:
    engine = PolicyEngine(Policy(), Vault())
    decision = engine.evaluate(
        ActionProposal(action=ActionType.NAVIGATE, url=url),
        SanitizedContext.model_construct(elements=[], url_host="portal.example.edu"),
    )
    assert decision.disposition is Disposition.DENY
    assert decision.rule == "not_a_web_url"


@pytest.mark.parametrize("url", NOT_WEB)
def test_browser_refuses_too(url: str) -> None:
    # Unstarted: the refusal must come before the page is ever touched.
    with pytest.raises(PerceptionError, match="Only http and https"):
        BrowserObserver.navigate(object.__new__(BrowserObserver), url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:80/x", "HTTPS://portal.example.edu"])
def test_web_urls_are_accepted(url: str) -> None:
    assert is_web_url(url)
