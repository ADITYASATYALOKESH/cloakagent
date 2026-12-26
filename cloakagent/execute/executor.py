"""Action execution.

This is the only place in the system where a protected value becomes plaintext,
and it happens as late as possible: after the policy decision, after any
approval, and immediately before the keystroke. The model emits
`[PASSWORD_1]`; Playwright types the real value. The secret never exists inside
any structure that was, or could be, sent to the model.
"""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field

from cloakagent.core.errors import (
    ExecutionError,
    StaleElementRef,
    VaultAccessDenied,
)
from cloakagent.core.types import ActionProposal, ActionType
from cloakagent.perception.browser import BrowserObserver
from cloakagent.privacy.vault import Vault


class ExecutionOutcome(BaseModel):
    """What happened when an action ran."""

    ok: bool
    action: ActionType
    ref: str | None = None
    detail: str = ""
    resolved_placeholders: list[str] = Field(default_factory=list)
    """Placeholders restored for this action. Names only -- never values."""
    duration_ms: float = 0.0
    retried: bool = False

    def audit_view(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": str(self.action),
            "ref": self.ref,
            "detail": self.detail,
            "resolved_placeholders": self.resolved_placeholders,
            "duration_ms": round(self.duration_ms, 1),
            "retried": self.retried,
        }


def safe_failure(exc: Exception) -> str:
    """Describe a failed action without quoting the browser's own error.

    This text is fed back to the model and written to the audit log. Playwright
    errors embed a call log with the literal argument -- `fill("<the password>")`
    -- and the element's markup, so passing one through sends a restored secret
    across the boundary. Only messages written in this codebase are quoted.
    """
    if isinstance(exc, ExecutionError):
        return str(exc)
    text = str(exc)
    if "is not an <input>" in text:
        return (
            "This element does not accept typed text. If it is a combobox, use "
            "action `select` with the option as `value`."
        )
    if "not a <select>" in text:
        return "This element is not a dropdown. Use action `type` or `click`."
    if "Timeout" in type(exc).__name__ or "Timeout" in text:
        return (
            "The action timed out: the element was not ready, or no option "
            "matched the given value."
        )
    return f"The browser could not perform this action ({type(exc).__name__})."


class ActionExecutor:
    """Runs validated actions against the browser."""

    def __init__(
        self,
        observer: BrowserObserver,
        vault: Vault,
        *,
        upload_paths: dict[str, str] | None = None,
        retry_once: bool = True,
    ) -> None:
        self.observer = observer
        self.vault = vault
        # Files the user has authorized for upload, by logical name. The model
        # never supplies a filesystem path -- it asks to upload, and the path
        # comes from this pre-authorized mapping.
        self.upload_paths = dict(upload_paths or {})
        self.retry_once = retry_once
        # Placeholders restored for the current action, so that an action that
        # fails after the vault released a value still says so in the audit log.
        self._resolved: list[str] = []

    # -- entry point -------------------------------------------------------- #

    def run(self, proposal: ActionProposal) -> ExecutionOutcome:
        """Execute `proposal`, retrying once on a transient failure."""
        started = time.perf_counter()
        self._resolved = []
        try:
            outcome = self._dispatch(proposal)
        except StaleElementRef as exc:
            # Not retried: the page changed, so the loop must re-observe rather
            # than act on whatever now sits at that position.
            return ExecutionOutcome(
                ok=False, action=proposal.action, ref=proposal.ref, detail=str(exc),
                resolved_placeholders=self._resolved,
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )
        except VaultAccessDenied as exc:
            # A hard stop. The policy engine should already have denied this; if
            # it did not, the vault refusing is the backstop working.
            return ExecutionOutcome(
                ok=False, action=proposal.action, ref=proposal.ref,
                detail=f"Vault refused: {exc}",
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )
        except Exception as exc:
            if not self.retry_once:
                return self._failed(
                    proposal, exc, started, retried=False, resolved=self._resolved
                )
            try:
                outcome = self._dispatch(proposal)
                outcome = outcome.model_copy(update={"retried": True})
            except Exception as retry_exc:
                return self._failed(
                    proposal, retry_exc, started, retried=True, resolved=self._resolved
                )

        return outcome.model_copy(
            update={"duration_ms": (time.perf_counter() - started) * 1000.0}
        )

    @staticmethod
    def _failed(
        proposal: ActionProposal,
        exc: Exception,
        started: float,
        *,
        retried: bool,
        resolved: list[str] | None = None,
    ) -> ExecutionOutcome:
        return ExecutionOutcome(
            ok=False,
            action=proposal.action,
            ref=proposal.ref,
            detail=safe_failure(exc),
            resolved_placeholders=resolved or [],
            duration_ms=(time.perf_counter() - started) * 1000.0,
            retried=retried,
        )

    # -- dispatch ---------------------------------------------------------- #

    def _dispatch(self, proposal: ActionProposal) -> ExecutionOutcome:
        handler = {
            ActionType.CLICK: self._click,
            ActionType.TYPE: self._type,
            ActionType.SELECT: self._select,
            ActionType.PRESS: self._press,
            ActionType.NAVIGATE: self._navigate,
            ActionType.SCROLL: self._scroll,
            ActionType.SUBMIT: self._submit,
            ActionType.UPLOAD: self._upload,
            ActionType.WAIT: self._wait,
            ActionType.GO_BACK: self._go_back,
            ActionType.GO_FORWARD: self._go_forward,
            ActionType.RELOAD: self._reload,
            ActionType.SEARCH_WEB: self._search_web,
            ActionType.NEW_TAB: self._tab_unsupported,
            ActionType.CLOSE_TAB: self._tab_unsupported,
            ActionType.SWITCH_TAB: self._tab_unsupported,
            ActionType.DONE: self._terminal,
            ActionType.ABORT: self._terminal,
        }.get(proposal.action)

        if handler is None:
            raise ExecutionError(f"No handler for action {proposal.action!r}.")
        return handler(proposal)

    # -- value resolution -------------------------------------------------- #

    def _resolve(self, proposal: ActionProposal) -> tuple[str, list[str]]:
        """Turn placeholders into real values, as late as possible.

        The origin passed to the vault is the page the agent is *actually* on,
        read from the live browser rather than from the proposal or the context.
        A proposal cannot misstate its own destination to obtain a value it
        should not get.
        """
        text = proposal.value or ""
        placeholders = self.vault.placeholders_in(text)
        if not placeholders:
            return text, []
        origin = self.observer.current_host()
        value = self.vault.resolve_text(text, origin)
        self._resolved = placeholders
        return value, placeholders

    # -- handlers ---------------------------------------------------------- #

    def _click(self, proposal: ActionProposal) -> ExecutionOutcome:
        ref = self._require_ref(proposal)
        self.observer.locator_for(ref).click()
        return ExecutionOutcome(ok=True, action=proposal.action, ref=ref, detail="clicked")

    def _type(self, proposal: ActionProposal) -> ExecutionOutcome:
        ref = self._require_ref(proposal)
        value, placeholders = self._resolve(proposal)
        locator = self.observer.locator_for(ref)
        locator.fill(value)
        return ExecutionOutcome(
            ok=True,
            action=proposal.action,
            ref=ref,
            # Reports the placeholder names, never the typed value, and never
            # its length -- a length is a hint about a secret.
            detail=(
                f"typed {len(placeholders)} protected value(s)"
                if placeholders
                else "typed literal text"
            ),
            resolved_placeholders=placeholders,
        )

    def _select(self, proposal: ActionProposal) -> ExecutionOutcome:
        ref = self._require_ref(proposal)
        value, placeholders = self._resolve(proposal)
        self.observer.locator_for(ref).select_option(value)
        return ExecutionOutcome(
            ok=True, action=proposal.action, ref=ref, detail="selected",
            resolved_placeholders=placeholders,
        )

    def _press(self, proposal: ActionProposal) -> ExecutionOutcome:
        key = (proposal.value or "Enter").strip()
        if proposal.ref:
            self.observer.locator_for(proposal.ref).press(key)
        else:
            self.observer.page.keyboard.press(key)
        return ExecutionOutcome(
            ok=True, action=proposal.action, ref=proposal.ref, detail=f"pressed {key}"
        )

    def _navigate(self, proposal: ActionProposal) -> ExecutionOutcome:
        if not proposal.url:
            raise ExecutionError("navigate requires a url.")
        self.observer.navigate(proposal.url)
        return ExecutionOutcome(
            ok=True, action=proposal.action, detail=f"navigated to {proposal.url}"
        )

    def _scroll(self, proposal: ActionProposal) -> ExecutionOutcome:
        amount = 600
        if proposal.value:
            try:
                amount = int(proposal.value)
            except ValueError:
                amount = -600 if "up" in proposal.value.lower() else 600
        self.observer.page.mouse.wheel(0, amount)
        return ExecutionOutcome(
            ok=True, action=proposal.action, detail=f"scrolled {amount}px"
        )

    def _submit(self, proposal: ActionProposal) -> ExecutionOutcome:
        ref = self._require_ref(proposal)
        locator = self.observer.locator_for(ref)
        locator.press("Enter")
        return ExecutionOutcome(ok=True, action=proposal.action, ref=ref, detail="submitted")

    def _upload(self, proposal: ActionProposal) -> ExecutionOutcome:
        """Attach a pre-authorized file.

        The model names a file; it never supplies a path. Resolving the name
        through a user-provided mapping means the agent cannot be talked into
        attaching an arbitrary file from disk.
        """
        ref = self._require_ref(proposal)
        wanted = (proposal.value or "").strip()
        path = self.upload_paths.get(wanted)
        if path is None:
            raise ExecutionError(
                f"{wanted!r} is not an authorized upload. "
                f"Available: {sorted(self.upload_paths) or 'none'}."
            )
        self.observer.set_file_input(ref, path)
        return ExecutionOutcome(
            ok=True, action=proposal.action, ref=ref, detail=f"attached {wanted}"
        )

    def _wait(self, proposal: ActionProposal) -> ExecutionOutcome:
        ms = 500
        if proposal.value:
            try:
                ms = max(0, min(5000, int(proposal.value)))
            except ValueError:
                ms = 500
        self.observer.page.wait_for_timeout(ms)
        return ExecutionOutcome(ok=True, action=proposal.action, detail=f"waited {ms}ms")

    def _go_back(self, proposal: ActionProposal) -> ExecutionOutcome:
        self.observer.page.go_back(wait_until="domcontentloaded")
        return ExecutionOutcome(ok=True, action=proposal.action, detail="went back")

    def _go_forward(self, proposal: ActionProposal) -> ExecutionOutcome:
        self.observer.page.go_forward(wait_until="domcontentloaded")
        return ExecutionOutcome(ok=True, action=proposal.action, detail="went forward")

    def _reload(self, proposal: ActionProposal) -> ExecutionOutcome:
        self.observer.page.reload(wait_until="domcontentloaded")
        return ExecutionOutcome(ok=True, action=proposal.action, detail="reloaded")

    def _search_web(self, proposal: ActionProposal) -> ExecutionOutcome:
        from urllib.parse import quote_plus

        query = (proposal.value or "").strip()
        if not query:
            raise ExecutionError("search_web requires a query in value.")
        url = f"https://www.google.com/search?q={quote_plus(query)}"
        self.observer.navigate(url)
        return ExecutionOutcome(ok=True, action=proposal.action, detail="searched web")

    def _tab_unsupported(self, proposal: ActionProposal) -> ExecutionOutcome:
        raise ExecutionError(
            f"{proposal.action} requires the Chrome extension multi-tab bridge."
        )

    def _terminal(self, proposal: ActionProposal) -> ExecutionOutcome:
        return ExecutionOutcome(
            ok=True, action=proposal.action, detail=proposal.reasoning or str(proposal.action)
        )

    @staticmethod
    def _require_ref(proposal: ActionProposal) -> str:
        if not proposal.ref:
            raise ExecutionError(f"{proposal.action} requires an element ref.")
        return proposal.ref
