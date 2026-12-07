"""Playwright-backed browser observation.

Uses the synchronous Playwright API. The agent loop is inherently sequential --
observe, reason, act, observe -- so async buys no concurrency here and costs
event-loop plumbing in every test.
"""

from __future__ import annotations

from typing import Any

from cloakagent.core.errors import ExecutionError, PerceptionError, StaleElementRef
from cloakagent.core.types import RawObservation
from cloakagent.perception.manifest import COLLECT_JS, ManifestBuilder

# Matches the selector list in COLLECT_JS. The two must agree: the Nth element
# matched here is the Nth entry of the manifest, which is how a ref resolves back
# to a locator without ever sending a selector to the model.
ELEMENT_SELECTOR = (
    "a[href], button, input, select, textarea, summary, "
    "[role=button], [role=link], [role=textbox], [role=checkbox], "
    "[role=radio], [role=combobox], [role=tab], [role=menuitem], "
    "[role=switch], [contenteditable=true], [onclick], "
    '[tabindex]:not([tabindex="-1"])'
)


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
    ) -> None:
        self.headless = headless
        self.capture_screenshots = capture_screenshots
        self.viewport = viewport
        self.timeout_ms = timeout_ms

        self.builder = ManifestBuilder()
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
                try:
                    closer()
                except Exception:
                    # Teardown failures must not mask the result of the run.
                    pass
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
        try:
            collected = page.evaluate(COLLECT_JS)
        except Exception as exc:
            raise PerceptionError(f"Could not read the page: {type(exc).__name__}") from exc

        elements = self.builder.build(list(collected.get("elements") or []))

        screenshot: bytes | None = None
        if self.capture_screenshots:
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

    # -- acting ------------------------------------------------------------ #

    def locator_for(self, ref: str) -> Any:
        """Resolve a ref to a Playwright locator.

        Raises on an unknown ref rather than guessing a target. A ref that no
        longer exists means the page changed, and the correct response is to
        re-observe, not to act on whatever now occupies that position.
        """
        index = self.builder.index_for(ref)
        if index is None:
            raise StaleElementRef(ref)
        locator = self.page.locator(ELEMENT_SELECTOR).nth(index)
        if locator.count() == 0:
            raise StaleElementRef(ref)
        return locator

    def current_host(self) -> str:
        from urllib.parse import urlparse

        return urlparse(self.page.url).netloc.lower()

    def set_file_input(self, ref: str, path: str) -> None:
        try:
            self.locator_for(ref).set_input_files(path)
        except StaleElementRef:
            raise
        except Exception as exc:
            raise ExecutionError(f"Could not attach {path} to {ref}: {exc}") from exc
