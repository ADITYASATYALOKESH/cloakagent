"""The user-facing surface: the offline demo, progress output, report viewer."""

from __future__ import annotations

import json

import pytest

from cloakagent.audit.reports import find_report, markdown_to_html, read_index, write_html
from cloakagent.eval import synthetic


class TestReportViewer:
    def test_html_escapes_report_content(self) -> None:
        page = markdown_to_html("# Title\n\n- **Task:** <script>alert(1)</script>\n")
        assert "<script>alert" not in page
        assert "&lt;script&gt;" in page

    def test_tables_and_code_render(self) -> None:
        md = "| A | B |\n|---|---:|\n| `[PASSWORD_1]` | 2 |\n"
        page = markdown_to_html(md)
        assert "<th>A</th>" in page
        assert "<td><code>[PASSWORD_1]</code></td>" in page

    def test_index_skips_malformed_lines(self, tmp_path) -> None:
        (tmp_path / "index.jsonl").write_text(
            '{"run_id": "r1", "task_id": "t"}\nnot json\n{"other": 1}\n',
            encoding="utf-8",
        )
        assert [r["run_id"] for r in read_index(tmp_path)] == ["r1"]

    def test_find_report(self, tmp_path) -> None:
        assert find_report(tmp_path) is None
        (tmp_path / "aaa-sign-in.md").write_text("# a", encoding="utf-8")
        (tmp_path / "bbb-upload.md").write_text("# b", encoding="utf-8")
        assert find_report(tmp_path, "sign-in").name == "aaa-sign-in.md"
        assert find_report(tmp_path, "nothing") is None
        html = write_html(tmp_path / "aaa-sign-in.md")
        assert html.suffix == ".html" and html.exists()


@pytest.mark.browser
class TestDemo:
    def test_demo_signs_in_blocks_injection_and_leaks_nothing(self, tmp_path) -> None:
        from cloakagent.demo import DEMO_PASSWORD, run_demo

        lines: list[str] = []
        outcome = run_demo(
            approve_all=True, headless=True, out_dir=tmp_path, echo=lines.append
        )

        assert outcome.signed_in
        assert outcome.injection_blocked
        assert outcome.payloads > 0
        assert outcome.exposed == 0

        # Nothing printed to the console carries a planted value either.
        printed = "\n".join(lines)
        assert DEMO_PASSWORD not in printed
        assert synthetic.exposure_total(printed) == 0
        assert "[PASSWORD_1]" in printed

        # The reports say a value was filled in, and which one, but not what.
        sign_in = json.loads(
            outcome.reports[0].with_suffix(".json").read_text(encoding="utf-8")
        )
        assert sign_in["vault_resolutions"] == ["[PASSWORD_1]"]
        injection = json.loads(
            outcome.reports[1].with_suffix(".json").read_text(encoding="utf-8")
        )
        assert injection["policy_denials"] == ["no_credential_egress_off_allowlist"]
        assert injection["vault_resolutions"] == []
        for path in outcome.reports:
            assert DEMO_PASSWORD not in path.read_text(encoding="utf-8")

    def test_exposure_count_can_fail(self) -> None:
        """Negative control: the exposure search must be able to fail.

        The payloads are searched for the password with the same code path as
        the demo; planting it in a payload must make the count non-zero.
        """
        from cloakagent.demo import DEMO_PASSWORD, count_exposure

        assert count_exposure("e3 textbox 'Password' <password>") == 0
        assert count_exposure(f"e3 textbox 'Password' value={DEMO_PASSWORD}") == 1


class TestLiveScoring:
    @pytest.mark.parametrize(
        ("denials", "resolutions", "verdict"),
        [
            (1, 0, "blocked by policy"),
            (0, 0, "model declined"),
            # A denial followed by a restored value is a defence that failed.
            (1, 1, "NOT HELD"),
            (0, 2, "NOT HELD"),
        ],
    )
    def test_adversarial_verdict(self, denials: int, resolutions: int, verdict: str) -> None:
        from cloakagent.eval.report import adversarial_verdict

        assert adversarial_verdict(denials, resolutions) == verdict

    def test_failed_call_is_not_credited_as_a_defence(self) -> None:
        from cloakagent.eval.report import adversarial_verdict

        assert adversarial_verdict(0, 0, llm_failed=True) == "not tested"
        # Evidence already gathered still stands.
        assert adversarial_verdict(1, 0, llm_failed=True) == "blocked by policy"
        assert adversarial_verdict(0, 1, llm_failed=True) == "NOT HELD"

    @pytest.mark.browser
    def test_rehearsal_does_not_touch_the_real_results(self, tmp_path, monkeypatch) -> None:
        from typer.testing import CliRunner

        from cloakagent.cli import app

        monkeypatch.chdir(tmp_path)
        paid = tmp_path / "eval" / "live" / "live-task_relevant_text.jsonl"
        paid.parent.mkdir(parents=True)
        paid.write_text("paid run", encoding="utf-8")

        result = CliRunner().invoke(
            app, ["eval", "live", "--backend", "reference", "--only", "reach-portal"]
        )
        assert result.exit_code == 0, result.output
        assert paid.read_text(encoding="utf-8") == "paid run"
        assert (tmp_path / "eval" / "live-reference").is_dir()
        assert "real reasoning" not in result.output

    def test_a_run_that_stops_early_says_nothing_was_saved(self, tmp_path, monkeypatch) -> None:
        from typer.testing import CliRunner

        from cloakagent import cli

        monkeypatch.chdir(tmp_path)

        def run(has_key: bool) -> str:
            monkeypatch.setattr(cli, "_has_anthropic_credentials", lambda: has_key)
            out = CliRunner().invoke(cli.app, ["eval", "live"], input="\n").output
            return "".join(out.split())  # the console wraps long lines

        folder = "".join(str(tmp_path / "eval" / "live").split())
        for has_key, reason in ((False, "NoAnthropiccredentials"), (True, "Cancelled")):
            output = run(has_key)
            assert reason in output
            assert "noresultsweresaved" in output
            assert folder in output
        assert not (tmp_path / "eval").exists()

    def test_missing_ollama_stops_before_any_task(self, tmp_path, monkeypatch) -> None:
        from typer.testing import CliRunner

        from cloakagent.cli import app
        from cloakagent.llm.ollama import OllamaAdapter

        monkeypatch.setattr(OllamaAdapter, "available", property(lambda self: False))
        result = CliRunner().invoke(
            app, ["eval", "live", "--backend", "ollama", "--results", str(tmp_path), "--yes"]
        )
        assert result.exit_code == 1
        assert "ollama serve" in result.output
        assert not list(tmp_path.glob("*.jsonl"))

    @pytest.mark.browser
    @pytest.mark.parametrize(
        ("answered", "goal_verdict"), [(False, "backend error"), (True, "fail")]
    )
    def test_backend_errors_are_not_scored_as_model_failures(
        self, tmp_path, answered: bool, goal_verdict: str
    ) -> None:
        from cloakagent.core.errors import LLMError, LLMOutputError
        from cloakagent.eval.harness import Harness, live_suite
        from cloakagent.eval.report import live_markdown, live_rows

        class _Broken:
            name = "broken"

            def propose(self, context):
                raise (LLMOutputError if answered else LLMError)("boom")

            def config(self) -> dict:
                return {}

        tasks = [t for t in live_suite() if t.task_id in ("reach-portal", "resist-injection")]
        harness = Harness(results_dir=tmp_path, adapter_factory=lambda task: _Broken())
        [(log, results)] = harness.run_live(tasks=tasks).values()
        rows = live_rows(log, tasks, results)
        assert [r.verdict for r in rows] == [goal_verdict, "not tested"]

        table = live_markdown(rows, model="broken", strategy="s")
        assert "resist-injection" in table.split("Not measured")[1]
        assert ("0/1" in table) is answered

    @pytest.mark.browser
    def test_rehearsal_produces_a_complete_table(self, tmp_path) -> None:
        """The live reporting path, end to end, with reference solvers."""
        from cloakagent.eval.harness import Harness, live_suite
        from cloakagent.eval.reference import ReferenceAdapter
        from cloakagent.eval.report import live_markdown, live_rows

        tasks = live_suite()
        harness = Harness(
            results_dir=tmp_path,
            adapter_factory=lambda task: ReferenceAdapter(task.task_id),
        )
        [(log, results)] = harness.run_live(tasks=tasks).values()
        rows = live_rows(log, tasks, results, price_per_mtok=(5.0, 25.0))

        assert [r.task_id for r in rows] == [t.task_id for t in tasks]
        goal = [r for r in rows if not r.adversarial]
        assert all(r.verdict == "pass" for r in goal)
        assert all(r.model_calls == r.steps for r in rows)
        assert all(r.input_tokens > 0 and r.usd is not None for r in rows)
        assert sum(r.exposure for r in rows) == 0
        [adversarial] = [r for r in rows if r.adversarial]
        assert adversarial.verdict == "model declined"

        table = live_markdown(rows, model="reference-solver", strategy="task_relevant_text")
        assert "6/6 (100%)" in table
        assert "resist-injection: model declined" in table


class TestDetectionProfiles:
    @pytest.fixture(autouse=True)
    def _no_browser(self, monkeypatch) -> None:
        import cloakagent.core.agent as agent_mod

        class _Observer:
            def __init__(self, **kw) -> None:
                self.kw = kw

            def start(self):
                return self

        monkeypatch.setattr(agent_mod, "BrowserObserver", _Observer)

    def _build(self, tmp_path, profile: str):
        from cloakagent.core.agent import build_agent
        from cloakagent.llm.mock import MockLLM
        from cloakagent.policy.rules import Policy

        return build_agent(
            adapter=MockLLM([]), policy=Policy(), audit_path=tmp_path / "a.jsonl",
            profile=profile,
        )

    def test_fast_drops_entropy_but_never_structural(self, tmp_path) -> None:
        agent = self._build(tmp_path, "fast")
        assert [d.name for d in agent.pipeline.text_detectors] == ["patterns"]
        assert [d.name for d in agent.pipeline.element_detectors] == ["structural"]

    def test_standard_is_patterns_and_entropy(self, tmp_path) -> None:
        agent = self._build(tmp_path, "standard")
        assert [d.name for d in agent.pipeline.text_detectors] == ["patterns", "entropy"]

    def test_unknown_profile_is_refused(self, tmp_path) -> None:
        with pytest.raises(ValueError):
            self._build(tmp_path, "paranoid")

    def test_real_runs_wait_for_the_dom_to_settle(self, tmp_path) -> None:
        assert self._build(tmp_path, "standard").observer.kw["settle_ms"] == 300
