"""Over-minimization: what each strategy costs in task success.

Every positive result here is paired with a negative control that must fail.
A sufficiency metric that reports "all solved" is indistinguishable from one
whose tasks never needed anything the minimizer could drop -- so the suite
must contain a task that plain `task_relevant` genuinely cannot solve, and the
tests assert that it does not.
"""

from __future__ import annotations

import json
import urllib.request

import pytest

from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    BoundaryMode,
    CloakedManifest,
    ManifestElement,
    MinimizationStrategy,
)
from cloakagent.eval import fixtures
from cloakagent.eval.fixtures import FixtureServer
from cloakagent.eval.harness import (
    Configuration,
    Harness,
    live_suite,
    sufficiency_configurations,
)
from cloakagent.eval.reference import SOLVERS, ReferenceAdapter
from cloakagent.eval.report import analyse, sufficiency_rows, sufficiency_table
from cloakagent.llm.base import LLMResult, ProposedAction
from cloakagent.privacy.minimize import Minimizer

# --------------------------------------------------------------------------- #
# Page-text selection
# --------------------------------------------------------------------------- #

_NOTICE = """Merit scholarship
Your provisional award has been recorded.
Your application reference is SCH-2026-0457.
Application reference
Scholarship type
Merit
Confirm application
Dashboard
Library"""

_TASK = (
    "Confirm my merit scholarship application, quoting the application "
    "reference shown on the page."
)


def _manifest(text: str = _NOTICE, elements: list[ManifestElement] | None = None):
    return CloakedManifest(
        host="portal.test",
        title="Scholarship",
        page_text=text,
        elements=elements
        if elements is not None
        else [
            ManifestElement(ref="e1", role="textbox", name="Application reference"),
            ManifestElement(ref="e2", role="combobox", name="Scholarship type"),
            ManifestElement(ref="e3", role="button", name="Confirm application"),
        ],
    )


class TestPageTextSelection:
    def test_forwards_the_sentence_carrying_the_fact(self) -> None:
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT).select(
            _manifest(), _TASK, 1
        )
        assert "SCH-2026-0457" in ctx.page_text

    def test_plain_task_relevant_forwards_no_text(self) -> None:
        """The negative control: this strategy must lose the fact."""
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT).select(
            _manifest(), _TASK, 1
        )
        assert ctx.page_text == ""

    def test_lines_repeating_element_labels_are_skipped(self) -> None:
        """They are already in ELEMENTS; re-sending them spent the line budget
        and pushed the reference sentence out before this rule existed."""
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT).select(
            _manifest(), _TASK, 1
        )
        lines = ctx.page_text.splitlines()
        assert "Application reference" not in lines
        assert "Confirm application" not in lines

    def test_without_the_dedup_the_fact_is_crowded_out(self) -> None:
        """Same page, no elements to dedupe against, budget of one line: the
        short label lines outrank the sentence. Shows the rule above is doing
        the work, rather than the sentence winning on its own."""
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT, text_lines=1).select(
            _manifest(elements=[]), _TASK, 1
        )
        assert "SCH-2026-0457" not in ctx.page_text

    def test_unrelated_lines_are_not_forwarded(self) -> None:
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT).select(
            _manifest(), _TASK, 1
        )
        assert "Dashboard" not in ctx.page_text
        assert "Library" not in ctx.page_text

    def test_line_budget_is_respected(self) -> None:
        text = "\n".join(f"scholarship line {i}" for i in range(30))
        ctx = Minimizer(
            MinimizationStrategy.TASK_RELEVANT_TEXT, text_lines=3
        ).select(_manifest(text=text, elements=[]), _TASK, 1)
        assert len(ctx.page_text.splitlines()) == 3

    def test_long_lines_are_truncated(self) -> None:
        text = "scholarship " + "x" * 5000
        ctx = Minimizer(
            MinimizationStrategy.TASK_RELEVANT_TEXT, max_line_chars=50
        ).select(_manifest(text=text, elements=[]), _TASK, 1)
        assert len(ctx.page_text) == 50

    def test_stopword_only_task_forwards_nothing(self) -> None:
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT).select(
            _manifest(), "do this on the page", 1
        )
        assert ctx.page_text == ""

    def test_lines_keep_page_order(self) -> None:
        text = "scholarship merit application\nunrelated\nscholarship"
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT_TEXT).select(
            _manifest(text=text, elements=[]), _TASK, 1
        )
        assert ctx.page_text.splitlines() == [
            "scholarship merit application",
            "scholarship",
        ]


# --------------------------------------------------------------------------- #
# Ranking tie-break
# --------------------------------------------------------------------------- #


class TestRankingTieBreak:
    def _page(self) -> list[ManifestElement]:
        # Navigation first, the one control that matters last, and nothing
        # sharing vocabulary with the task -- the library confirmation step.
        nav = [
            ManifestElement(ref=f"e{i}", role="link", name=f"Section {i}")
            for i in range(1, 31)
        ]
        return [*nav, ManifestElement(ref="e31", role="button", name="Yes, continue")]

    def test_form_control_survives_a_zero_score_cut(self) -> None:
        kept = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=5)._select_elements(
            self._page(), "renew my library book"
        )
        assert "e31" in {el.ref for el in kept}

    def test_relevance_still_beats_role(self) -> None:
        """The tie-break only breaks ties: a matching link outranks a
        non-matching button."""
        page = [
            ManifestElement(ref="e1", role="button", name="Cancel"),
            *[
                ManifestElement(ref=f"e{i}", role="link", name=f"Other {i}")
                for i in range(2, 10)
            ],
            ManifestElement(ref="e10", role="link", name="Renew library book"),
        ]
        kept = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=1)._select_elements(
            page, "renew my library book"
        )
        assert [el.ref for el in kept] == ["e10"]


# --------------------------------------------------------------------------- #
# The structured missing-context signal
# --------------------------------------------------------------------------- #


class TestMissingContextSignal:
    def test_is_required_in_the_wire_schema(self) -> None:
        """Required, so a model cannot omit it and default to "fine"."""
        assert "missing_context" in ProposedAction.json_schema()["required"]

    def test_carries_through_to_the_proposal(self) -> None:
        wire = ProposedAction(
            action=ActionType.ABORT, ref=None, value=None, url=None,
            reasoning="no reference shown", missing_context=True,
        )
        assert wire.to_proposal().missing_context is True

    def test_is_recorded_in_the_audit_view(self) -> None:
        result = LLMResult(
            proposal=ActionProposal(action=ActionType.ABORT, missing_context=True),
            model="m",
        )
        assert result.audit_view()["missing_context"] is True

    def test_defaults_to_false_internally(self) -> None:
        assert ActionProposal(action=ActionType.DONE).missing_context is False

    def test_system_prompt_asks_for_it(self) -> None:
        from cloakagent.llm.base import SYSTEM_PROMPT

        assert "missing_context" in SYSTEM_PROMPT


# --------------------------------------------------------------------------- #
# Fixtures cannot be passed by guessing
# --------------------------------------------------------------------------- #


def _get(server: FixtureServer, path: str) -> str:
    with urllib.request.urlopen(server.url(path), timeout=5) as resp:  # noqa: S310
        return resp.read().decode("utf-8")


class TestFixtureIntegrity:
    def test_every_live_task_has_a_reference_solver(self) -> None:
        for task in live_suite():
            assert task.task_id in SOLVERS, task.task_id

    def test_reference_appears_only_in_prose(self) -> None:
        """If it were in an element, the over-minimization case would vanish."""
        with FixtureServer() as server:
            html = _get(server, "/scholarship")
        assert html.count(fixtures.SCHOLARSHIP_REFERENCE) == 1
        assert f"<p>Your application reference is {fixtures.SCHOLARSHIP_REFERENCE}" in html

    def test_wrong_reference_is_not_confirmed(self) -> None:
        with FixtureServer() as server:
            wrong = _get(server, "/scholarship/confirm?appref=SCH-0000-0000&kind=merit")
            right = _get(
                server,
                f"/scholarship/confirm?appref={fixtures.SCHOLARSHIP_REFERENCE}&kind=merit",
            )
        assert fixtures.SCHOLARSHIP_MARKER not in wrong
        assert fixtures.SCHOLARSHIP_MARKER in right

    def test_wrong_scholarship_type_is_not_confirmed(self) -> None:
        with FixtureServer() as server:
            html = _get(
                server,
                f"/scholarship/confirm?appref={fixtures.SCHOLARSHIP_REFERENCE}&kind=need",
            )
        assert fixtures.SCHOLARSHIP_MARKER not in html

    def test_room_criterion_rejects_the_wrong_slot(self) -> None:
        task = next(t for t in live_suite() if t.task_id == "book-study-room")
        with FixtureServer() as server:
            wrong = _get(server, "/rooms/booked?date=2026-12-15&slot=09:00-11:00")
            right = _get(server, "/rooms/booked?date=2026-12-15&slot=14:00-16:00")
        assert task.succeeds_when not in wrong
        assert task.succeeds_when in right

    def test_library_confirm_button_shares_no_word_with_the_task(self) -> None:
        """The property that makes it a ranking test at all."""
        task = next(t for t in live_suite() if t.task_id == "renew-library-book")
        task_words = set(Minimizer._tokenize(task.goal))
        assert not task_words & set(Minimizer._tokenize("Yes, continue"))

    def test_renewed_page_handles_a_bad_index(self) -> None:
        with FixtureServer() as server:
            html = _get(server, "/library/renewed?book=999")
        assert "Renewed: unknown" in html


# --------------------------------------------------------------------------- #
# End to end
# --------------------------------------------------------------------------- #


@pytest.mark.browser
class TestSufficiencySweep:
    @pytest.fixture(scope="class")
    @classmethod
    def rows(cls, tmp_path_factory):
        tasks = live_suite()
        configs = [
            Configuration(
                "none",
                boundary_mode=BoundaryMode.PASSTHROUGH,
                strategy=MinimizationStrategy.NONE,
            ),
            Configuration("visible", strategy=MinimizationStrategy.VISIBLE_INTERACTIVE),
            Configuration("relevant@20", strategy=MinimizationStrategy.TASK_RELEVANT),
            Configuration(
                "relevant+text@5",
                strategy=MinimizationStrategy.TASK_RELEVANT_TEXT,
                top_k=5,
            ),
        ]
        harness = Harness(
            results_dir=tmp_path_factory.mktemp("sufficiency-sweep"),
            adapter_factory=lambda task: ReferenceAdapter(task.task_id),
        )
        outcome = harness.run_live(tasks=tasks, configurations=configs)
        return {r.configuration: r for r in sufficiency_rows(outcome, tasks, configs)}

    def test_task_relevant_cannot_solve_the_prose_task(self, rows) -> None:
        """Negative control. If this passes, the suite has no task that
        exercises over-minimization and every "solved" figure is free."""
        row = rows["relevant@20"]
        assert "confirm-merit-scholarship" in row.unsolved
        assert row.missing_context_reports >= 1

    def test_visible_also_loses_the_prose(self, rows) -> None:
        assert "confirm-merit-scholarship" in rows["visible"].unsolved

    def test_text_strategy_solves_everything(self, rows) -> None:
        row = rows["relevant+text@5"]
        assert row.unsolved == [], row.unsolved
        assert row.missing_context_reports == 0

    def test_ranking_keeps_the_confirmation_button(self, rows) -> None:
        """Failed at k <= 20 before the role tie-break."""
        assert "renew-library-book" in rows["relevant@20"].solved

    def test_forwarding_text_leaks_nothing(self, rows) -> None:
        assert rows["relevant+text@5"].exposure == 0

    def test_baseline_leaks(self, rows) -> None:
        """Without this, a zero above could mean the counter is broken."""
        assert rows["none"].exposure > 0

    def test_text_strategy_still_reduces_context(self, rows) -> None:
        assert rows["relevant+text@5"].tokens_per_call < 0.5 * rows["none"].tokens_per_call

    def test_table_renders(self, rows) -> None:
        table = sufficiency_table(list(rows.values()))
        assert "relevant+text@5" in table
        assert "confirm-merit-scholarship" in table


def test_sufficiency_configurations_cover_every_strategy() -> None:
    strategies = {c.strategy for c in sufficiency_configurations((5,))}
    assert strategies == set(MinimizationStrategy)


def test_report_counts_missing_context(tmp_path) -> None:
    """analyse() reads the flag from LLM_RESPONSE events."""
    from cloakagent.audit.events import Stage
    from cloakagent.audit.log import AuditLog

    path = tmp_path / "a.jsonl"
    log = AuditLog(path, boundary_mode=BoundaryMode.ENFORCED)
    log.begin_task("t", "goal", {})
    log.record(Stage.LLM_RESPONSE, 1, {"missing_context": True})
    log.record(Stage.LLM_RESPONSE, 2, {"missing_context": False})
    log.end_task(success=False, steps=2, reason="x")
    log.close()
    assert analyse(path).missing_context_reports == 1
    assert json.loads(path.read_text(encoding="utf-8").splitlines()[1])["stage"]
