"""Semantic context minimization.

Decides what the model actually needs for the current step and discards the rest.
Three strategies are provided because comparing them *is* the context-reduction
result: `none` is the baseline a conventional agent would send,
`visible_interactive` applies perceptual relevance, and `task_relevant` adds
lexical relevance to the task description.

Minimization is a privacy mechanism in its own right, independent of cloaking. A
value that is never selected is never exposed, regardless of whether any detector
recognized it -- which is the only defence that covers sensitive content the
detectors miss.
"""

from __future__ import annotations

from cloakagent.core.types import (
    CloakedManifest,
    ManifestElement,
    MinimizationStrategy,
    SanitizedContext,
)

# Roles a user can act on. Everything else is page furniture.
INTERACTIVE_ROLES = frozenset(
    {
        "button", "link", "textbox", "searchbox", "checkbox", "radio",
        "combobox", "listbox", "option", "menuitem", "menuitemcheckbox",
        "menuitemradio", "tab", "slider", "spinbutton", "switch", "textarea",
        "select", "input", "file", "a", "summary",
    }
)


class Minimizer:
    """Reduces a cloaked manifest to the context one step requires."""

    def __init__(
        self,
        strategy: MinimizationStrategy = MinimizationStrategy.TASK_RELEVANT,
        *,
        top_k: int = 25,
        include_disabled: bool = False,
    ) -> None:
        self.strategy = strategy
        self.top_k = top_k
        self.include_disabled = include_disabled

    # -- entry point -------------------------------------------------------- #

    def select(
        self,
        manifest: CloakedManifest,
        task: str,
        step: int,
        *,
        history: list[str] | None = None,
        notes: list[str] | None = None,
    ) -> SanitizedContext:
        """Build the sanitized context for this step."""
        elements = self._select_elements(manifest.elements, task)

        all_notes = list(notes or [])
        if manifest.withheld_visual_items:
            all_notes.append(
                f"{manifest.withheld_visual_items} sensitive item(s) are visible on "
                f"screen but were withheld from this context."
            )
        dropped = len(manifest.elements) - len(elements)
        if dropped > 0:
            all_notes.append(
                f"{dropped} element(s) on this page were omitted as not relevant "
                f"to the task. Say so if you believe something necessary is missing."
            )

        return SanitizedContext(
            task=task,
            step=step,
            url_host=manifest.host,
            page_title=manifest.title,
            # Only the baseline strategy forwards the page body. Dropping it is
            # the single largest reduction minimization achieves, and it is also
            # where most incidental personal data on a page lives.
            page_text=(
                manifest.page_text
                if self.strategy is MinimizationStrategy.NONE
                else ""
            ),
            elements=elements,
            available_placeholders=manifest.placeholders,
            history=list(history or []),
            notes=all_notes,
            strategy=self.strategy,
        )

    # -- strategies --------------------------------------------------------- #

    def _select_elements(
        self, elements: list[ManifestElement], task: str
    ) -> list[ManifestElement]:
        if self.strategy is MinimizationStrategy.NONE:
            return list(elements)

        candidates = [el for el in elements if self._is_actionable(el)]

        if self.strategy is MinimizationStrategy.VISIBLE_INTERACTIVE:
            return candidates

        return self._rank_by_relevance(candidates, task)

    def _is_actionable(self, el: ManifestElement) -> bool:
        if el.role.lower() not in INTERACTIVE_ROLES:
            return False
        if not el.visible:
            return False
        if not el.enabled and not self.include_disabled:
            return False
        return True

    def _rank_by_relevance(
        self, candidates: list[ManifestElement], task: str
    ) -> list[ManifestElement]:
        """Keep the top-k most task-relevant elements, plus the essential ones.

        Pure ranking is not safe on its own: a login form's submit button often
        shares no vocabulary with "upload my report", and dropping it would make
        the task impossible for reasons the model cannot diagnose. The focused
        element and every credential field are therefore retained regardless of
        score -- the model must always be able to see where it is and where
        protected values belong.
        """
        if len(candidates) <= self.top_k:
            return candidates

        scores = self._score(candidates, task)
        ranked = sorted(
            range(len(candidates)), key=lambda i: scores[i], reverse=True
        )
        keep = set(ranked[: self.top_k])

        for i, el in enumerate(candidates):
            if el.focused or el.structurally_sensitive:
                keep.add(i)

        return [el for i, el in enumerate(candidates) if i in keep]

    def _score(self, candidates: list[ManifestElement], task: str) -> list[float]:
        """Lexical relevance of each element's label to the task description."""
        corpus = [self._element_text(el) for el in candidates]
        query = self._tokenize(task)
        if not query:
            return [0.0] * len(candidates)

        try:
            from rank_bm25 import BM25Okapi

            bm25 = BM25Okapi([self._tokenize(doc) or ["\x00"] for doc in corpus])
            return [float(s) for s in bm25.get_scores(query)]
        except Exception:
            # Token overlap is a weak substitute, but a missing optional
            # dependency should degrade ranking quality rather than break the run.
            qset = set(query)
            return [
                float(len(qset & set(self._tokenize(doc)))) for doc in corpus
            ]

    @staticmethod
    def _element_text(el: ManifestElement) -> str:
        parts = [el.role, el.name or ""]
        if el.input_type:
            parts.append(el.input_type)
        return " ".join(parts)

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return [t for t in "".join(
            c.lower() if c.isalnum() else " " for c in text
        ).split() if len(t) > 1]
