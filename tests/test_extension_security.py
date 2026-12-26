"""Security tests for the Chrome extension, run against its real scripts.

The side panel, the background worker and the content script are loaded
unmodified into Chromium. Only the `chrome.*` API between them is a stand-in,
and the bridge behind them is the real one with a scripted model.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext
from cloakagent.llm.base import LLMResult
from cloakagent.server.app import BridgeService, create_server

pytestmark = pytest.mark.browser

EXTENSION = Path(__file__).resolve().parent.parent / "extension"
PASSWORD = "NotARealPass42!"
PORTAL = "portal.example.edu"
FORUM = "forum.example.net"

PAGES = {
    PORTAL: '<h1>Portal</h1><input type="password" aria-label="Password">',
    FORUM: '<h1>Forum</h1><textarea aria-label="Public reply"></textarea>',
}

# Registers listeners the way chrome.runtime.onMessage does, and lets the test
# deliver a message and await its reply.
LISTENER_STUB = """
window.__listeners = [];
window.__deliver = (msg) => new Promise((resolve) => window.__listeners[0](msg, null, resolve));
"""

CONTENT_STUB = LISTENER_STUB + """
window.chrome = { runtime: { onMessage: { addListener: (f) => window.__listeners.push(f) } } };
"""

BACKGROUND_STUB = LISTENER_STUB + """
window.chrome = {
  sidePanel: { setPanelBehavior: async () => {} },
  runtime: { onMessage: { addListener: (f) => window.__listeners.push(f) } },
  scripting: {
    executeScript: async ({ target, func }) =>
      func ? pyRunInTab(target.tabId, String(func)) : pyInject(target.tabId),
  },
  tabs: {
    query: async () => [await pyActiveTab()],
    get: async (id) => {
      const tab = await pyTab(id);
      if (!tab) throw new Error(`No tab with id: ${id}.`);
      return tab;
    },
    sendMessage: async (id, msg, options) => pySendToTab(id, msg, options?.documentId ?? null),
  },
};
"""

PANEL_STUB = """
window.chrome = {
  runtime: { sendMessage: (msg) => pySendToBackground(msg), getURL: (p) => p },
  storage: { local: { get: async () => ({ bridgeToken: "%s" }), set: async () => {} } },
  tabs: {
    create: async () => {},
    onActivated: { addListener: () => {} },
    onUpdated: { addListener: () => {} },
  },
};
window.SpeechRecognition = class {
  start() { window.__recognition = this; if (this.onstart) this.onstart(); }
  stop() {}
};
window.__say = (text) => {
  const result = [{ transcript: text }];
  result.isFinal = true;
  window.__recognition.onresult({ resultIndex: 0, results: [result] });
};
"""


class ScriptedModel:
    """Proposes the given actions in order, then `done`. Records what it saw."""

    name = "scripted"
    model = "scripted"

    def __init__(self, actions: list[ActionProposal]) -> None:
        self.actions = list(actions)
        self.seen: list[SanitizedContext] = []
        self.while_thinking: Callable[[], None] = lambda: None

    def propose(self, context: SanitizedContext) -> LLMResult:
        self.seen.append(context)
        self.while_thinking()
        action = (
            self.actions.pop(0)
            if self.actions
            else ActionProposal(action=ActionType.DONE, reasoning="finished")
        )
        return LLMResult(proposal=action, model=self.model)


class FakeChrome:
    """Two web tabs, the background worker and the side panel."""

    def __init__(self, context: Any, bridge_url: str, token: str) -> None:
        self.bridge_url = bridge_url
        self.after_api_call: Callable[[str], None] = lambda path: None
        self.after_chrome_call: Callable[[str], None] = lambda name: None
        context.route("**/*", self._serve)

        self.tabs: dict[int, Any] = {}
        for tab_id, host in enumerate((PORTAL, FORUM), start=1):
            self.tabs[tab_id] = context.new_page()
            self.tabs[tab_id].goto(f"https://{host}/")
            self._inject(tab_id)
        self.active = 1

        self.background = context.new_page()
        self.background.expose_function("pyActiveTab", lambda: self._tab(self.active))
        self.background.expose_function("pyTab", self._tab)
        self.background.expose_function("pyInject", self._inject)
        self.background.expose_function("pyRunInTab", self._run_in_tab)
        self.background.expose_function("pySendToTab", self._send_to_tab)
        self.background.evaluate("(s) => { (0, eval)(s); }", BACKGROUND_STUB)
        self.background.evaluate(
            "(s) => { (0, eval)(s); }", (EXTENSION / "background.js").read_text("utf-8")
        )

        self.panel = context.new_page()
        self.panel.expose_function("pySendToBackground", self.send)
        self.panel.add_init_script(PANEL_STUB % token)
        self.panel.goto("http://localhost/sidepanel.html")

    # -- chrome.* ---------------------------------------------------------- #

    def _tab(self, tab_id: int) -> dict[str, Any] | None:
        page = self.tabs.get(tab_id)
        if page is None:
            return None
        info = {"id": tab_id, "url": page.url, "title": "", "status": "complete"}
        self.after_chrome_call("tabs.get")
        return info

    def _inject(self, tab_id: int) -> None:
        script = CONTENT_STUB + (EXTENSION / "content.js").read_text("utf-8")
        self.tabs[tab_id].evaluate("(s) => { (0, eval)(s); }", script)

    def _run_in_tab(self, tab_id: int, func: str) -> list[dict[str, Any]]:
        page = self.tabs[tab_id]
        results = [{"documentId": str(id(page)), "result": page.evaluate(func)}]
        self.after_chrome_call("executeScript")
        return results

    def _send_to_tab(self, tab_id: int, msg: dict[str, Any], document_id: str | None) -> Any:
        page = self.tabs[tab_id]
        if document_id not in (None, str(id(page))):
            raise RuntimeError("Could not establish connection. Receiving end does not exist.")
        reply = page.evaluate("(m) => window.__deliver(m)", msg)
        self.after_chrome_call(msg["type"])
        return reply

    def send(self, msg: dict[str, Any]) -> Any:
        """Deliver `msg` to the background worker, as the panel does."""
        return self.background.evaluate("(m) => window.__deliver(m)", msg)

    # -- network ----------------------------------------------------------- #

    def _serve(self, route: Any) -> None:
        request = route.request
        host, _, path = request.url.split("://", 1)[1].partition("/")
        if host == "127.0.0.1:8765":
            self._forward(route, f"/{path}")
        elif host == "localhost":
            route.fulfill(path=str(EXTENSION / path))
        else:
            route.fulfill(body=PAGES.get(host, ""), content_type="text/html")

    def _forward(self, route: Any, path: str) -> None:
        request = route.request
        call = urllib.request.Request(
            f"{self.bridge_url}{path}",
            data=request.post_data_buffer,
            headers={
                name: value
                for name, value in request.headers.items()
                if name.lower().startswith(("x-", "content-t"))
            },
            method=request.method,
        )
        try:
            with urllib.request.urlopen(call, timeout=10) as reply:
                status, body = reply.status, reply.read()
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read()
        self.after_api_call(path)
        route.fulfill(
            status=status,
            body=body,
            content_type="application/json",
            headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*"},
        )

    # -- the user ---------------------------------------------------------- #

    def switch_to(self, tab_id: int) -> None:
        self.active = tab_id

    def close_tab(self, tab_id: int) -> None:
        self.tabs.pop(tab_id)

    def run_task(self, task: str) -> None:
        self.panel.wait_for_selector("#conn-dot.online")
        self.panel.fill("#task-input", task)
        self.panel.click("#btn-run")

    def wait_until_idle(self) -> None:
        self.panel.wait_for_selector("#btn-run:not(.hidden)")

    def wait_for_approval(self) -> None:
        self.panel.wait_for_selector("#approval-card:not(.hidden)")

    @property
    def log(self) -> str:
        return str(self.panel.inner_text("#activity-log"))

    @property
    def portal_password(self) -> str:
        return str(self.tabs[1].input_value("input"))

    @property
    def forum_reply(self) -> str:
        return str(self.tabs[2].input_value("textarea"))


def type_password() -> ActionProposal:
    return ActionProposal(
        action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]", reasoning="Fill the password"
    )


@pytest.fixture(scope="module")
def chromium() -> Iterator[Any]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        yield browser
        browser.close()


@pytest.fixture
def model() -> ScriptedModel:
    return ScriptedModel([type_password()])


@pytest.fixture
def chrome(chromium: Any, tmp_path: Path, model: ScriptedModel) -> Iterator[FakeChrome]:
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        # The forum is allowlisted too: the tab, not the allowlist, must be
        # what keeps the password out of it.
        f"allowed_origins: [{PORTAL}, {FORUM}]\nmax_steps: 5\n", encoding="utf-8"
    )
    service = BridgeService(
        policy_path=policy,
        home=tmp_path,
        audit_dir=tmp_path / "runs",
        token="test-token-0123456789abcdef",
        adapter_override=model,
    )
    service.add_vault_secret({"origin": PORTAL, "name": "password", "value": PASSWORD})
    server, _ = create_server(port=0, service=service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    context = chromium.new_context()
    context.set_default_timeout(10_000)
    try:
        yield FakeChrome(context, f"http://127.0.0.1:{server.server_address[1]}", service.token)
    finally:
        context.close()
        server.shutdown()
        server.server_close()
        service.close()


# --------------------------------------------------------------------------- #
# A run belongs to the tab it started on
# --------------------------------------------------------------------------- #


def test_approved_password_is_not_typed_into_another_tab(chrome: FakeChrome) -> None:
    # The forum has been observed before, so it also has an element `e1`.
    chrome.send({"type": "OBSERVE_TAB", "tabId": 2})
    chrome.switch_to(2)
    assert chrome.send({"type": "OBSERVE_TAB"})["observation"]["elements"][0]["ref"] == "e1"
    chrome.switch_to(1)

    def user_switches_tab(path: str) -> None:
        if path == "/api/session/approve":
            chrome.switch_to(2)

    chrome.after_api_call = user_switches_tab
    chrome.run_task("Sign in with my password")
    chrome.wait_for_approval()
    chrome.panel.click("[data-appr=once]")
    chrome.wait_until_idle()

    assert chrome.forum_reply == ""
    assert chrome.portal_password == PASSWORD


def test_run_keeps_reading_the_tab_it_started_on(
    chrome: FakeChrome, model: ScriptedModel
) -> None:
    model.actions = [ActionProposal(action=ActionType.SCROLL, reasoning="Look further down")]
    model.while_thinking = lambda: chrome.switch_to(2)

    chrome.run_task("Read the portal")
    chrome.wait_until_idle()

    assert [c.url_host for c in model.seen] == [PORTAL, PORTAL]


def test_run_stops_when_its_tab_is_closed(chrome: FakeChrome, model: ScriptedModel) -> None:
    def user_closes_tab() -> None:
        chrome.close_tab(1)
        chrome.switch_to(2)

    model.actions = [ActionProposal(action=ActionType.SCROLL, reasoning="Look further down")]
    model.while_thinking = user_closes_tab

    chrome.run_task("Read the portal")
    chrome.wait_until_idle()

    assert [c.url_host for c in model.seen] == [PORTAL]
    assert "tab this task started on was closed" in chrome.log


@pytest.mark.parametrize(
    ("tab", "origin"),
    [
        pytest.param({"tabId": 1}, {"origin": FORUM}, id="tab-is-now-on-another-site"),
        pytest.param({"tabId": 1}, {}, id="approved-site-not-stated"),
        pytest.param({}, {"origin": PORTAL}, id="tab-not-stated"),
    ],
)
def test_action_is_refused_unless_tab_and_site_are_confirmed(
    chrome: FakeChrome, tab: dict[str, Any], origin: dict[str, Any]
) -> None:
    chrome.send({"type": "OBSERVE_TAB", "tabId": 1})
    command = {"action": "type", "ref": "e1", "value": PASSWORD, **origin}

    reply = chrome.send({"type": "EXECUTE_ACTION", "command": command, **tab})

    assert reply["ok"] is False
    assert chrome.portal_password == ""


@pytest.mark.parametrize("moment", ["tabs.get", "CLOAK_PING", "executeScript"])
def test_password_does_not_follow_the_tab_to_another_page(chrome: FakeChrome, moment: str) -> None:
    """Going Back can restore a page that was observed earlier, with `e1` still live."""
    chrome.send({"type": "OBSERVE_TAB", "tabId": 2})
    chrome.send({"type": "OBSERVE_TAB", "tabId": 1})
    forum = chrome.tabs[2]

    def tab_goes_back(call: str) -> None:
        if call == moment:
            chrome.tabs[1] = forum

    chrome.after_chrome_call = tab_goes_back
    command = {"action": "type", "ref": "e1", "value": PASSWORD, "origin": PORTAL}
    reply = chrome.send({"type": "EXECUTE_ACTION", "tabId": 1, "command": command})

    assert chrome.forum_reply == ""
    assert reply["ok"] is False


def test_action_runs_when_tab_and_site_match(chrome: FakeChrome) -> None:
    chrome.send({"type": "OBSERVE_TAB", "tabId": 1})
    command = {"action": "type", "ref": "e1", "value": PASSWORD, "origin": PORTAL}

    reply = chrome.send({"type": "EXECUTE_ACTION", "tabId": 1, "command": command})

    assert reply["ok"] is True
    assert chrome.portal_password == PASSWORD


# --------------------------------------------------------------------------- #
# Voice
# --------------------------------------------------------------------------- #


def parse(chrome: FakeChrome, spoken: str, *, rememberable: bool = True) -> Any:
    return chrome.panel.evaluate(
        "async ([t, r]) => (await import('/approval_voice.js')).parseApprovalCommand(t, r)",
        [spoken, rememberable],
    )


def test_spoken_refusals_never_approve(chrome: FakeChrome) -> None:
    refusals = [
        "deny", "no", "Stop.", "cancel", "don't allow", "don\u2019t allow it", "dont allow",
        "do not allow this", "do not approve", "never allow", "not okay", "please don't approve",
        "you can't allow that", "cannot allow", "disallow", "I refuse", "not for this session",
        "won't approve that",
    ]
    assert {s: parse(chrome, s) for s in refusals} == {s: {"decision": "deny"} for s in refusals}


def test_only_a_plain_approval_phrase_approves(chrome: FakeChrome) -> None:
    unclear = [
        "allow me to think", "is it okay", "what does approve do", "yesterday", "",
        "they said yes to the other one", "how long is a session", "what a day",
    ]
    assert {s: parse(chrome, s) for s in unclear} == dict.fromkeys(unclear)


def test_offered_approval_phrases_still_work(chrome: FakeChrome) -> None:
    spoken = {
        "Allow once.": "once", "allow": "once", "approve": "once", "yes": "once", "okay": "once",
        "yes, allow once": "once", "session": "session", "allow session": "session",
        "allow for this session": "session", "24h": "day", "24 hours": "day",
        "allow 24 hours": "day", "allow twenty-four hours": "day",
    }
    assert {s: parse(chrome, s) for s in spoken} == {
        s: {"decision": d} for s, d in spoken.items()
    }


def test_spoken_grant_is_refused_when_not_rememberable(chrome: FakeChrome) -> None:
    for spoken in ("session", "24 hours"):
        assert set(parse(chrome, spoken, rememberable=False)) == {"error"}


def test_saying_dont_allow_does_not_release_the_password(chrome: FakeChrome) -> None:
    chrome.run_task("Sign in with my password")
    chrome.wait_for_approval()
    chrome.panel.click("#btn-appr-voice")
    chrome.panel.evaluate("window.__say(\"don't allow\")")
    chrome.wait_until_idle()

    assert chrome.portal_password == ""
    assert "declined by user" in chrome.log


def test_panel_says_that_voice_audio_leaves_the_device(chrome: FakeChrome) -> None:
    notice = chrome.panel.locator("#voice-privacy-note")

    assert notice.count() == 1
    assert notice.is_visible()
    assert "Google" in notice.inner_text()

    chrome.run_task("Sign in with my password")
    chrome.wait_for_approval()
    assert "Google" in chrome.panel.inner_text("#approval-card")


def test_overlay_is_drawn_on_the_run_tab(chrome: FakeChrome, model: ScriptedModel) -> None:
    """Pinning the run must not leave its overlay following the user."""
    model.actions = []
    model.while_thinking = lambda: chrome.switch_to(2)
    chrome.run_task("Read the portal")
    chrome.wait_until_idle()
    chrome.tabs[1].wait_for_selector("#__cloakagent_overlay_root__", state="attached")

    assert chrome.tabs[2].locator("#__cloakagent_overlay_root__").count() == 0


def test_fake_chrome_serves_the_real_panel(chrome: FakeChrome) -> None:
    """Guards the harness: a panel that failed to load would pass the tests above."""
    chrome.panel.wait_for_selector("#conn-dot.online")
    assert json.loads(chrome.panel.evaluate("JSON.stringify(typeof window.__say)")) == "function"
