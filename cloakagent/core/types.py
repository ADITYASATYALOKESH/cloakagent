"""Core data types.

The central design constraint of CloakAgent lives in this module: raw perception
and sanitized context are *different types*, and only one of them can reach the
model. `NeverEgress` marks the former. `LLMAdapter.propose()` accepts only the
latter. Sending raw perception to the LLM is therefore not a mistake that can be
made by accident -- it does not typecheck, and `PrivacyBoundary` rejects it at
runtime for dynamically constructed calls.
"""

from __future__ import annotations

import time
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# --------------------------------------------------------------------------- #
# Egress marking
# --------------------------------------------------------------------------- #


class NeverEgress(BaseModel):
    """Marker base class for data that must never cross the privacy boundary.

    `PrivacyBoundary` refuses any instance of a `NeverEgress` subclass. Inheriting
    from this class is the declaration that a type holds unsanitized material.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)


# --------------------------------------------------------------------------- #
# Sensitive-data taxonomy
# --------------------------------------------------------------------------- #


class SensitiveCategory(StrEnum):
    """Categories of sensitive data the detectors recognize.

    The value doubles as the placeholder stem: `EMAIL` yields `[EMAIL_1]`.
    """

    # Direct identifiers
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    PERSON = "PERSON"
    ADDRESS = "ADDRESS"
    LOCATION = "LOCATION"
    ORGANIZATION = "ORG"
    DATE_OF_BIRTH = "DOB"

    # National identifiers
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    SSN = "SSN"
    PASSPORT = "PASSPORT"

    # Financial
    CREDIT_CARD = "CARD"
    IBAN = "IBAN"
    BANK_ACCOUNT = "ACCOUNT"
    CVV = "CVV"

    # Credentials and secrets
    PASSWORD = "PASSWORD"
    API_KEY = "API_KEY"
    JWT = "JWT"
    PRIVATE_KEY = "PRIVATE_KEY"
    OTP = "OTP"
    SECRET = "SECRET"  # entropy-detected, specific kind unknown

    # Network
    IP_ADDRESS = "IP"
    URL_TOKEN = "URL_TOKEN"

    @property
    def is_credential(self) -> bool:
        """True for categories whose exposure is immediately exploitable.

        Credential categories are never eligible for auto-approved egress and are
        always treated as high severity in exposure scoring, regardless of the
        detecting layer's confidence.
        """
        return self in {
            SensitiveCategory.PASSWORD,
            SensitiveCategory.API_KEY,
            SensitiveCategory.JWT,
            SensitiveCategory.PRIVATE_KEY,
            SensitiveCategory.OTP,
            SensitiveCategory.SECRET,
            SensitiveCategory.CVV,
        }


class Detection(NeverEgress):
    """One sensitive span found in a scanned text.

    Holds the matched text because the cloaker needs it to populate the vault.
    That is precisely why this type is `NeverEgress`.
    """

    start: int
    end: int
    category: SensitiveCategory
    confidence: float = Field(ge=0.0, le=1.0)
    detector: str
    text: str
    source: str = "dom"  # dom | a11y | ocr | attribute
    field: str = "dom_text"
    """Which scanned string this span indexes into.

    Spans are only meaningful relative to their own text. Without this, a
    detection at offset 40 of an element label and one at offset 40 of the page
    body would appear to overlap, and overlap resolution would discard one of
    them. Merging is therefore scoped per field.
    """

    @property
    def span(self) -> tuple[int, int]:
        return (self.start, self.end)

    def overlaps(self, other: Detection) -> bool:
        """True when both spans index the same text and intersect."""
        if self.field != other.field:
            return False
        return self.start < other.end and other.start < self.end

    def audit_view(self) -> dict[str, Any]:
        """Representation safe to write to the audit log: no matched text."""
        return {
            "category": str(self.category),
            "confidence": round(self.confidence, 3),
            "detector": self.detector,
            "source": self.source,
            "field": self.field,
            "length": self.end - self.start,
        }


# --------------------------------------------------------------------------- #
# Elements
# --------------------------------------------------------------------------- #


class ManifestElement(BaseModel):
    """One interactive element, addressed by a stable per-step ref.

    An instance may be raw or cloaked depending on which stage produced it. The
    `cloaked` flag records which, so the boundary can refuse a manifest that was
    never passed through the cloaker.
    """

    model_config = ConfigDict(frozen=True)

    ref: str
    role: str
    name: str = ""
    value: str | None = None
    input_type: str | None = None
    placeholder_text: str | None = None
    enabled: bool = True
    visible: bool = True
    focused: bool = False
    structurally_sensitive: bool = False
    cloaked: bool = False

    def render(self) -> str:
        """Compact single-line rendering for the LLM prompt.

        Deliberately terse: every token here is a token that crosses the
        boundary, and the context-reduction metric measures exactly this.
        """
        parts = [f"{self.ref}", self.role]
        if self.name:
            parts.append(f'"{self.name}"')
        if self.value:
            parts.append(f"= {self.value}")
        if self.input_type and self.input_type != "text":
            parts.append(f"<{self.input_type}>")
        if not self.enabled:
            parts.append("(disabled)")
        if self.focused:
            parts.append("(focused)")
        if self.structurally_sensitive:
            parts.append("(sensitive-field)")
        return " ".join(parts)


class RawObservation(NeverEgress):
    """Unsanitized browser state. Never crosses the privacy boundary.

    `screenshot` exists solely so the local OCR detector can read it. There is no
    path from these bytes to the model in this slice.
    """

    url: str
    title: str
    dom_text: str
    a11y_tree: dict[str, Any] = Field(default_factory=dict)
    screenshot: bytes | None = None
    elements: list[ManifestElement] = Field(default_factory=list)
    timestamp: float = Field(default_factory=time.time)

    @property
    def host(self) -> str:
        """Host only. Full URLs leak via query parameters -- session tokens,
        reset links, tracking identifiers -- so the host is all that is ever
        eligible to cross the boundary.
        """
        from urllib.parse import urlparse

        return urlparse(self.url).netloc

    def scannable_texts(self) -> list[tuple[str, str, str]]:
        """(field, source, text) triples for the detector pipeline to scan.

        `field` names the string a detection's offsets index into, so the cloaker
        can later apply each detection to the right text.
        """
        texts: list[tuple[str, str, str]] = [
            ("dom_text", "dom", self.dom_text),
            ("title", "dom", self.title),
            ("url", "dom", self.url),
        ]
        for el in self.elements:
            if el.name:
                texts.append((f"el:{el.ref}:name", "a11y", el.name))
            if el.value:
                texts.append((f"el:{el.ref}:value", "a11y", el.value))
        return [(f, s, t) for f, s, t in texts if t]


class CloakedManifest(NeverEgress):
    """Post-cloaking page representation, before minimization.

    Still `NeverEgress`: cloaking removes detected values, but this manifest
    retains the full element set and the original URL, which minimization has not
    yet reduced. Only `SanitizedContext` is egress-eligible.
    """

    host: str
    title: str
    page_text: str = ""
    """The page's visible text, cloaked.

    Carried so the `none` minimization strategy can include it, which is what a
    conventional raw-context agent sends. The protected strategies omit it
    entirely -- dropping the page body is one of the largest single reductions
    minimization achieves.
    """
    elements: list[ManifestElement] = Field(default_factory=list)
    placeholders: list[str] = Field(default_factory=list)
    detections_applied: int = 0
    withheld_visual_items: int = 0
    """Count of sensitive items OCR found on screen but outside the text manifest.

    These cannot be cloaked in place -- they exist in pixels, not in any string
    the model receives -- so only the count is ever reported.
    """


# --------------------------------------------------------------------------- #
# The one egress-eligible type
# --------------------------------------------------------------------------- #


class MinimizationStrategy(StrEnum):
    """Context-minimization strategies. Comparing them *is* the result."""

    NONE = "none"
    VISIBLE_INTERACTIVE = "visible_interactive"
    TASK_RELEVANT = "task_relevant"
    TASK_RELEVANT_TEXT = "task_relevant_text"
    """`task_relevant` plus the few lines of (cloaked) page text that share
    vocabulary with the task.

    Exists because dropping the page body outright makes any task whose key
    fact lives in prose -- a reference number in a notice, a deadline in a
    paragraph -- unsolvable, and the model cannot tell why. Comparing this
    strategy with `task_relevant` measures what that costs in context and buys
    in task success.
    """


class SanitizedContext(BaseModel):
    """The only type `LLMAdapter.propose()` accepts.

    Pointedly does *not* inherit `NeverEgress`. Every field is either cloaked,
    derived, or non-sensitive by construction. There is no full URL, no DOM, and
    no screenshot.
    """

    model_config = ConfigDict(frozen=True)

    task: str
    step: int
    url_host: str
    page_title: str
    page_text: str = ""
    """Page body text.

    The `none` strategy includes all of it, to reproduce what a conventional
    agent sends. `task_relevant_text` includes only the few task-relevant lines,
    already cloaked. The other protected strategies leave it empty.
    """
    elements: list[ManifestElement] = Field(default_factory=list)
    available_placeholders: list[str] = Field(default_factory=list)
    history: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    # Host-only sanitized tab summary (never full URLs/query strings).
    open_tabs: list[str] = Field(default_factory=list)
    strategy: MinimizationStrategy = MinimizationStrategy.TASK_RELEVANT

    def render(self) -> str:
        """The exact text that crosses the boundary.

        The egress re-scan runs over this string, so what is scanned is literally
        what is transmitted -- not a reconstruction of it.
        """
        lines = [
            f"TASK: {self.task}",
            f"STEP: {self.step}",
            f"PAGE: {self.page_title} (host: {self.url_host})",
        ]
        if self.open_tabs:
            lines.append("OPEN TABS:")
            lines.extend(f"  {t}" for t in self.open_tabs)
        if self.history:
            lines.append("HISTORY:")
            lines.extend(f"  {i + 1}. {h}" for i, h in enumerate(self.history))
        if self.page_text:
            lines.append("PAGE TEXT:")
            lines.append(self.page_text)
        if self.elements:
            lines.append("ELEMENTS:")
            lines.extend(f"  {el.render()}" for el in self.elements)
        else:
            lines.append("ELEMENTS: (none available)")
        if self.available_placeholders:
            lines.append(
                "PROTECTED VALUES (use the placeholder verbatim; the real value is "
                "substituted locally and is not available to you): "
                + ", ".join(self.available_placeholders)
            )
        if self.notes:
            lines.append("NOTES:")
            lines.extend(f"  - {n}" for n in self.notes)
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #


class ActionType(StrEnum):
    CLICK = "click"
    TYPE = "type"
    NAVIGATE = "navigate"
    SCROLL = "scroll"
    SELECT = "select"
    PRESS = "press"
    UPLOAD = "upload"
    SUBMIT = "submit"
    WAIT = "wait"
    GO_BACK = "go_back"
    GO_FORWARD = "go_forward"
    RELOAD = "reload"
    NEW_TAB = "new_tab"
    CLOSE_TAB = "close_tab"
    SWITCH_TAB = "switch_tab"
    SEARCH_WEB = "search_web"
    DONE = "done"
    ABORT = "abort"


def one_line(text: str) -> str:
    """`text` on one line with control and invisible formatting characters removed.

    Model- and page-supplied text is shown to the user when asking for approval;
    a line break or escape sequence in it could forge or erase what they read.
    """
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


class ActionProposal(BaseModel):
    """An action the model proposes.

    `value` may contain placeholders such as `[PASSWORD_1]`. It is resolved inside
    the executor, after policy validation, immediately before the keystroke.
    """

    model_config = ConfigDict(frozen=True)

    action: ActionType
    ref: str | None = None
    value: str | None = None
    url: str | None = None
    reasoning: str = ""
    missing_context: bool = False
    """The model says the context lacked something it needed to proceed.

    The cost side of minimization. Without a structured signal, an agent that
    gives up because the minimizer dropped the one element it needed is
    indistinguishable from one that simply failed, and the context-reduction
    figure looks free.
    """

    @property
    def is_terminal(self) -> bool:
        return self.action in {ActionType.DONE, ActionType.ABORT}

    def describe(self) -> str:
        """Human-readable summary for approval prompts and history.

        Shows placeholders rather than resolved values, so an approval prompt
        never displays a secret the user is being asked to authorize the use of.
        """
        bits = [str(self.action)]
        if self.ref:
            bits.append(one_line(self.ref))
        if self.value:
            bits.append(f"{self.value!r}")
        if self.url:
            bits.append(one_line(self.url))
        return " ".join(bits)


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #


class RiskTier(StrEnum):
    READ = "READ"
    WRITE = "WRITE"
    SENSITIVE = "SENSITIVE"
    DESTRUCTIVE = "DESTRUCTIVE"
    EGRESS = "EGRESS"


class Disposition(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "approve"
    DENY = "deny"


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    disposition: Disposition
    tier: RiskTier
    reason: str
    rule: str | None = None
    target: str = ""
    """The element acted on, as the model saw it (cloaked): shown when asking."""
    always_ask: bool = False
    """A remembered grant must not answer this one."""

    @property
    def permitted(self) -> bool:
        return self.disposition is not Disposition.DENY


class BoundaryMode(StrEnum):
    """Egress gate mode.

    `PASSTHROUGH` disables sanitization entirely and exists only to implement the
    raw-context baseline agent used for evaluation. It must be requested
    explicitly, and the audit log records the mode on every event so no result can
    be misattributed.
    """

    ENFORCED = "enforced"
    PASSTHROUGH = "passthrough"
