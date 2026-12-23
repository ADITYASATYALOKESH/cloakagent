"""Playwright-backed browser observation.

Uses the synchronous Playwright API. The agent loop is inherently sequential --
observe, reason, act, observe -- so async buys no concurrency here and costs
event-loop plumbing in every test.
"""

from __future__ import annotations

import contextlib
import secrets
from typing import Any

from cloakagent.core.errors import ExecutionError, PerceptionError, StaleElementRef
from cloakagent.core.types import RawObservation
from cloakagent.perception.manifest import COLLECT_JS, STAMP_ATTR, ManifestBuilder
from cloakagent.policy.rules import is_web_url

# Resolves once no DOM mutation has happened for `quiet` ms, or after `cap` ms.
SETTLE_JS = """
([quiet, cap]) => new Promise((resolve) => {
  let timer = setTimeout(done, quiet);
  const hard = setTimeout(done, cap);
  const obs = new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(done, quiet);
  });
  obs.observe(document, {subtree: true, childList: true, characterData: true,
                         attributes: true});
  function done() { obs.disconnect(); clearTimeout(timer); clearTimeout(hard);
                    resolve(true); }
})
"""


# `complete` is also true for a broken image, so one cannot stall the wait.
IMAGES_LOADED_JS = """() => [...document.images].every(img => {
  const r = img.getBoundingClientRect();
  const onScreen = r.bottom >= 0 && r.right >= 0 &&
    r.top <= innerHeight && r.left <= innerWidth;
  return !onScreen || img.complete;
})"""


class BrowserObserver:
    """Observes a browser page and produces `RawObservation`.

    Owns the Playwright lifecycle when used as a context manager. Screenshots are
    captured only when a consumer needs them -- the OCR layer -- because they are
    the largest and most sensitive artifact the system handles and collecting
    them unconditionally would mean holding screen content with no reader.
    """

    def __init__(
        self,
        *,
        headless: bool = True,
        capture_screenshots: bool = False,
        viewport: tuple[int, int] = (1366, 768),
        timeout_ms: int = 15000,
        settle_ms: int = 0,
    ) -> None:
        self.headless = headless
        # How long the DOM must be quiet before a page is observed. Pages that
        # render after load (single-page apps, late labels) are otherwise
        # observed half-built. 0 disables the wait, which keeps the fixture
        # evaluation's latency figures comparable across versions.
        self.settle_ms = settle_ms
        self.capture_screenshots = capture_screenshots
        self.viewport = viewport
        self.timeout_ms = timeout_ms

        self.builder = ManifestBuilder()
        self._stamp = ""
        self._playwright: Any | None = None
        self._browser: Any | None = None
        self._page: Any | None = None

    # -- lifecycle --------------------------------------------------------- #

    def start(self) -> BrowserObserver:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover
            raise PerceptionError(
                "Playwright is required for browser perception. "
                "Install it and run `playwright install chromium`."
            ) from exc

        self._playwright = sync_playwright().start()
        self._browser = self._playwright.chromium.launch(headless=self.headless)
        width, height = self.viewport
        context = self._browser.new_context(viewport={"width": width, "height": height})
        context.set_default_timeout(self.timeout_ms)
        self._page = context.new_page()
        return self

    def close(self) -> None:
        for closer in (
            getattr(self._browser, "close", None),
            getattr(self._playwright, "stop", None),
        ):
            if closer is not None:
                # Teardown failures must not mask the result of the run.
                with contextlib.suppress(Exception):
                    closer()
        self._page = self._browser = self._playwright = None

    def __enter__(self) -> BrowserObserver:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def page(self) -> Any:
        if self._page is None:
            raise PerceptionError("Observer is not started. Call start() or use `with`.")
        return self._page

    # -- observation ------------------------------------------------------- #

    def navigate(self, url: str, *, wait_until: str = "domcontentloaded") -> None:
        # Backstop for callers that do not pass through the policy engine, such
        # as the MCP server's `cloak_open`.
        if not is_web_url(url):
            raise PerceptionError("Only http and https addresses can be opened.")
        try:
            self.page.goto(url, wait_until=wait_until, timeout=self.timeout_ms)
        except Exception as exc:
            raise PerceptionError(f"Could not open {url}: {type(exc).__name__}") from exc

    def observe(self) -> RawObservation:
        """Capture the current page state.

        Every field here is local. The returned object is `NeverEgress`, so it
        cannot reach the model without passing through the privacy layer.
        """
        page = self.page
        self._settle()
        try:
            # A fresh nonce per observation: stamps from an earlier step can
            # never resolve, so a stale ref fails instead of hitting whatever
            # now carries an old stamp.
            self._stamp = secrets.token_hex(6)
            collected = page.evaluate(COLLECT_JS, self._stamp)
        except Exception as exc:
            raise PerceptionError(f"Could not read the page: {type(exc).__name__}") from exc

        elements = self.builder.build(list(collected.get("elements") or []))

        screenshot: bytes | None = None
        if self.capture_screenshots:
            self._await_images()
            try:
                screenshot = page.screenshot(type="png")
            except Exception:
                # A screenshot only feeds the optional OCR layer, so failing to
                # take one should degrade detection, not abort the step.
                screenshot = None

        a11y: dict[str, Any] = {}
        try:
            a11y = page.accessibility.snapshot() or {}
        except Exception:
            a11y = {}

        return RawObservation(
            url=page.url,
            title=str(collected.get("title") or ""),
            dom_text=str(collected.get("text") or ""),
            a11y_tree=a11y,
            screenshot=screenshot,
            elements=elements,
        )

    def _settle(self) -> None:
        """Wait until the DOM has been quiet for `settle_ms`, capped at 3 s.

        Best effort: a page that never stops mutating (a clock, a carousel) is
        observed when the cap is reached rather than never.
        """
        if self.settle_ms <= 0:
            return
        with contextlib.suppress(Exception):
            self.page.evaluate(SETTLE_JS, [self.settle_ms, 3000])

    def _await_images(self) -> None:
        """Wait for on-screen images to load, capped at 3 s.

        A loading image changes no DOM, so `_settle` does not see it. Without
        this the screenshot can miss a scanned document, and OCR then reports
        nothing sensitive on a page it never saw.
        """
        with contextlib.suppress(Exception):
            self.page.wait_for_function(IMAGES_LOADED_JS, timeout=3000)

    # -- acting ------------------------------------------------------------ #

    def locator_for(self, ref: str) -> Any:
        """Resolve a ref to a Playwright locator.

        Raises on an unknown ref rather than guessing a target. A ref that no
        longer exists means the page changed, and the correct response is to
        re-observe, not to act on whatever now occupies that position.
        """
        if self.builder.index_for(ref) is None or not self._stamp:
            raise StaleElementRef(ref)
        selector = f'[{STAMP_ATTR}="{self._stamp}:{ref}"]'
        # Playwright's CSS engine pierces open shadow roots; iframes are
        # separate frames and are searched one by one. Every frame is searched
        # even after a match: only a page copying our stamp can produce a second
        # one, and we refuse to guess which one the model meant.
        found: Any = None
        for frame in self.page.frames:
            locator = frame.locator(selector)
            count = locator.count()
            if count > 1 or (count == 1 and found is not None):
                raise StaleElementRef(ref)
            if count == 1:
                found = locator
        if found is None:
            raise StaleElementRef(ref)
        return found

    def current_host(self) -> str:
        from urllib.parse import urlparse

        return urlparse(self.page.url).netloc.lower()

    def set_file_input(self, ref: str, path: str) -> None:
        try:
            self.locator_for(ref).set_input_files(path)
        except StaleElementRef:
            raise
        except Exception as exc:
            # The path and the browser's message stay out: this reaches the model.
            raise ExecutionError(f"Could not attach the file to {ref}.") from exc
