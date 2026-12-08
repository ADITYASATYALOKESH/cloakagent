"""Semantic context minimization.

Decides what the model actually needs for the current step and discards the rest.
Four strategies are provided because comparing them *is* the context-reduction
result: `none` is the baseline a conventional agent would send,
`visible_interactive` applies perceptual relevance, `task_relevant` adds
lexical relevance to the task description, and `task_relevant_text` adds back
the few lines of page prose that share vocabulary with the task.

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

# Words that carry no task signal. Only used for page-text selection, where a
# line matching the task on "the" or "page" alone would be noise that crosses the
# boundary for nothing.
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in",
        "is", "it", "me", "my", "of", "on", "or", "page", "shown", "that",
        "the", "this", "to", "using", "with", "you", "your",
    }
)

# Roles that move between pages rather than act on the current one.
_NAVIGATION = frozenset({"link", "a"})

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
        text_lines: int = 5,
        max_line_chars: int = 200,
    ) -> None:
        self.strategy = strategy
        self.top_k = top_k
        self.include_disabled = include_disabled
        self.text_lines = text_lines
        self.max_line_chars = max_line_chars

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
        page_text = self._select_text(manifest.page_text, task, elements)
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
            page_text=page_text,
            elements=elements,
            available_placeholders=manifest.placeholders,
            history=list(history or []),
            notes=all_notes,
            strategy=self.strategy,
        )

    # -- strategies --------------------------------------------------------- #

    def _select_text(
        self, page_text: str, task: str, elements: list[ManifestElement]
    ) -> str:
        """The page prose this strategy forwards.

        Only the baseline forwards the whole body. Dropping it is the single
        largest reduction minimization achieves, and it is also where most
        incidental personal data on a page lives. `task_relevant_text` forwards
        at most `text_lines` lines, each sharing at least one content word with
        the task, in page order so a sentence's context is not scrambled.

        Lines that only repeat the label or value of an element already in the
        context are skipped. Without that, BM25's length normalization prefers
        exactly those short label lines, and the five-line budget is spent
        re-sending the element list while the sentence carrying the fact the
        task needs is dropped.
        """
        if self.strategy is MinimizationStrategy.NONE:
            return page_text
        if self.strategy is not MinimizationStrategy.TASK_RELEVANT_TEXT:
            return ""

        query = {t for t in self._tokenize(task) if t not in _STOPWORDS}
        if not query:
            return ""
        already_sent = {
            self._normalize(text)
            for el in elements
            for text in (el.name, el.value)
            if text
        }
        lines = [
            line.strip()[: self.max_line_chars]
            for line in page_text.splitlines()
            if line.strip() and self._normalize(line) not in already_sent
        ]
        matching = [
            i for i, line in enumerate(lines) if query & set(self._tokenize(line))
        ]
        if not matching:
            return ""

        scores = self._score_texts([lines[i] for i in matching], sorted(query))
        best = sorted(
            range(len(matching)), key=lambda j: scores[j], reverse=True
        )[: self.text_lines]
        return "\n".join(lines[matching[j]] for j in sorted(best))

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
        return el.enabled or self.include_disabled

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
        # Ties are broken in favour of form controls over links. Lexical
        # ranking scores most of a page at zero, and breaking those ties by
        # page order keeps whatever comes first -- usually navigation -- and
        # drops a confirmation button whose label shares no word with the task
        # ("Yes, continue" for "renew my book"). Links are furniture far more
        # often than form controls are.
        ranked = sorted(
            range(len(candidates)),
            key=lambda i: (scores[i], candidates[i].role.lower() not in _NAVIGATION),
            reverse=True,
        )
        keep = set(ranked[: self.top_k])

        for i, el in enumerate(candidates):
            if el.focused or el.structurally_sensitive:
                keep.add(i)

        return [el for i, el in enumerate(candidates) if i in keep]

    def _score(self, candidates: list[ManifestElement], task: str) -> list[float]:
        """Lexical relevance of each element's label to the task description."""
        return self._score_texts(
            [self._element_text(el) for el in candidates], self._tokenize(task)
        )

    def _score_texts(self, corpus: list[str], query: list[str]) -> list[float]:
        """BM25 relevance of each document to the query tokens."""
        if not query:
            return [0.0] * len(corpus)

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

    @classmethod
    def _normalize(cls, text: str) -> str:
        return " ".join(cls._tokenize(text))

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return [t for t in "".join(
            c.lower() if c.isalnum() else " " for c in text
        ).split() if len(t) > 1]
