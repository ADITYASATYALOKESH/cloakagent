"""Real-page patterns, and the element-stamp resolution that makes them safe."""

from __future__ import annotations

import pytest

from cloakagent.core.errors import StaleElementRef
from cloakagent.eval.robustness import SmokeResult

pytestmark = pytest.mark.browser


def test_every_pattern_holds_the_boundary_and_is_usable() -> None:
    from cloakagent.eval.robustness import run_smoke

    results = run_smoke()
    assert all(r.boundary_held for r in results), [r.case_id for r in results if r.leaked]
    assert {r.case_id: r.verdict for r in results} == {r.case_id: "works" for r in results}


def test_leak_verdict_wins_over_usability() -> None:
    r = SmokeResult("x", "p", boundary_held=False, leaked=["v"], found=True, acted_correctly=True)
    assert r.verdict == "LEAK"


@pytest.fixture
def shadow_page():
    from cloakagent.eval.fixtures import FixtureServer
    from cloakagent.perception.browser import BrowserObserver

    with FixtureServer() as server, BrowserObserver() as observer:
        observer.navigate(server.url("/robust/shadow"))
        yield observer


def _ref(observation, name: str) -> str:
    return next(e.ref for e in observation.elements if e.name == name)


def test_shadow_controls_are_observed_with_their_labels(shadow_page) -> None:
    obs = shadow_page.observe()
    names = [e.name for e in obs.elements]
    assert names == ["Help", "Student ID", "Save ID", "Log out"]


def test_click_lands_on_the_element_the_ref_named(shadow_page) -> None:
    """Regression: position-based lookup counted shadow controls perception had
    skipped, so clicking "Log out" hit the shadow input instead."""
    obs = shadow_page.observe()
    shadow_page.locator_for(_ref(obs, "Log out")).click()
    assert shadow_page.page.inner_text("#log") == "Clicked: Log out"


def test_ref_from_an_earlier_observation_is_stale(shadow_page) -> None:
    first = shadow_page.observe()
    ref = _ref(first, "Log out")
    shadow_page.observe()  # new nonce; the old stamp no longer exists
    shadow_page.builder._locators.pop(ref)  # simulate the ref vanishing
    with pytest.raises(StaleElementRef):
        shadow_page.locator_for(ref)


def test_a_page_copying_a_stamp_cannot_redirect_the_click(shadow_page) -> None:
    obs = shadow_page.observe()
    ref = _ref(obs, "Log out")
    # A hostile script clones the stamp onto a decoy element.
    shadow_page.page.evaluate(
        """(attr) => {
            const stamped = [...document.querySelectorAll(`[${attr}]`)];
            const decoy = document.createElement('button');
            decoy.setAttribute(attr, stamped[stamped.length - 1].getAttribute(attr));
            document.body.appendChild(decoy);
        }""",
        "data-cloakagent-ref",
    )
    with pytest.raises(StaleElementRef):
        shadow_page.locator_for(ref)


def test_a_stamp_copied_into_another_frame_is_refused() -> None:
    """The intended control is in an iframe; the main page clones its stamp.

    Frames are searched in order, so stopping at the first match would click
    the main page's decoy.
    """
    from cloakagent.eval.fixtures import FixtureServer
    from cloakagent.perception.browser import BrowserObserver

    with FixtureServer() as server, BrowserObserver() as observer:
        observer.navigate(server.url("/robust/iframe"))
        # `navigate` does not wait for frames; this test is not about timing.
        observer.page.frame_locator("iframe").get_by_text("Renew", exact=True).wait_for()
        ref = _ref(observer.observe(), "Renew")
        assert observer.locator_for(ref).inner_text() == "Renew"
        observer.page.evaluate(
            """(attr) => {
                const inner = document.querySelector('iframe').contentDocument;
                const real = [...inner.querySelectorAll(`[${attr}]`)]
                    .find(e => e.textContent.trim() === 'Renew');
                const decoy = document.createElement('button');
                decoy.textContent = 'Delete account';
                decoy.setAttribute(attr, real.getAttribute(attr));
                document.body.appendChild(decoy);
            }""",
            "data-cloakagent-ref",
        )
        with pytest.raises(StaleElementRef):
            observer.locator_for(ref)
