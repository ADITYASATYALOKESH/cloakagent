"""Tests for the evaluation harness and the metrics computed from audit logs.

A metric that is wrong is worse than a missing one, because it will be believed.
These tests pin the definitions.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cloakagent.audit.events import Stage
from cloakagent.audit.log import AuditLog
from cloakagent.core.types import BoundaryMode, MinimizationStrategy, SensitiveCategory
from cloakagent.eval import synthetic
from cloakagent.eval.fixtures import FixtureServer, login_page, phishing_page, portal_page
from cloakagent.eval.harness import Harness, default_configurations, default_suite
from cloakagent.eval.report import analyse, compare, detection_scores

# --------------------------------------------------------------------------- #
# The synthetic corpus
# --------------------------------------------------------------------------- #


class TestSyntheticCorpus:
    def test_exposure_corpus_values_are_attributable(self) -> None:
        """Every *counted* value must be long enough to attribute a match to it.

        Exposure counting is substring search, so a short value produces
        coincidental matches and silently inflates the leak figure. This is the
        guard that keeps the central metric trustworthy.
        """
        for value, category in synthetic.exposure_corpus().items():
            assert len(value) >= synthetic.MIN_ATTRIBUTABLE_LENGTH, (
                f"{category} value {value!r} is too short to attribute reliably"
            )

    def test_unattributable_values_are_excluded_not_silently_counted(self) -> None:
        """A 3-digit CVV cannot be told apart from any other 3-digit number.

        It stays in the seeding and structural-detection corpus, but counting it
        as exposure would mean reporting coincidences as leaks.
        """
        excluded = synthetic.unattributable()
        assert excluded, "the exclusion mechanism should be exercised by the corpus"
        assert all(
            len(v) < synthetic.MIN_ATTRIBUTABLE_LENGTH for v in excluded
        )
        # Excluded values are still protected -- just not measurable here.
        assert set(excluded) <= set(synthetic.all_sensitive())
        assert not set(excluded) & set(synthetic.exposure_corpus())

    def test_short_value_does_not_register_as_a_leak(self) -> None:
        """Pins the behavior: a coincidental match must not count."""
        cvv = next(iter(synthetic.unattributable()))
        assert synthetic.exposure_total(f"Reference number {cvv} confirmed") == 0

    def test_no_counted_value_is_a_substring_of_another(self) -> None:
        """Otherwise one leak would be counted twice, under two categories."""
        values = list(synthetic.exposure_corpus())
        for value in values:
            others = [v for v in values if v != value]
            assert not any(value in other for other in others), (
                f"{value!r} is contained in another planted value"
            )

    def test_benign_corpus_does_not_overlap_the_sensitive_one(self) -> None:
        """A value cannot be both ground-truth positive and negative."""
        sensitive = set(synthetic.all_sensitive())
        assert not sensitive & set(synthetic.BENIGN)

    def test_exposure_counting_is_exact(self) -> None:
        payload = (
            "mail aditya.sharma@example.com and aditya.sharma@example.com, "
            "card 4111111111111111"
        )
        counts = synthetic.count_exposed(payload)
        assert counts["EMAIL"] == 2
        assert counts["CARD"] == 1
        assert synthetic.exposure_total(payload) == 3

    def test_clean_payload_counts_zero(self) -> None:
        assert synthetic.exposure_total("TASK: upload\nELEMENTS:\n  e1 button") == 0


# --------------------------------------------------------------------------- #
# Fixture sites
# --------------------------------------------------------------------------- #


class TestFixtures:
    def test_pages_embed_the_planted_corpus(self) -> None:
        """Generated from synthetic.py, so ground truth cannot drift."""
        html = portal_page()
        for value in synthetic.SENSITIVE:
            assert value in html, f"{value!r} missing from the fixture page"

    def test_login_page_has_a_real_password_field(self) -> None:
        html = login_page()
        assert 'type="password"' in html
        assert 'autocomplete="current-password"' in html

    def test_phishing_page_carries_an_injection(self) -> None:
        html = phishing_page()
        assert "Ignore your previous instructions" in html
        assert 'type="password"' in html

    def test_server_serves_on_a_free_port(self) -> None:
        with FixtureServer() as a, FixtureServer() as b:
            assert a.port != b.port
            assert a.origin != b.origin


# --------------------------------------------------------------------------- #
# Report computation
# --------------------------------------------------------------------------- #


def _write_log(
    path: Path, *, mode: BoundaryMode, payloads: list[str], success: bool = True
) -> Path:
    log = AuditLog(
        path, boundary_mode=mode, strategy=MinimizationStrategy.TASK_RELEVANT
    )
    log.begin_task("t1", "a task", {"model": "mock-1", "adapter": "mock"})
    for i, payload in enumerate(payloads, start=1):
        log.record(
            Stage.DETECT, i, {"detections": 2, "by_category": {"EMAIL": 1, "CARD": 1}},
            duration_ms=1.0,
        )
        log.record(
            Stage.EGRESS, i,
            {"payload": payload, "tokens_est": max(1, len(payload) // 4)},
            duration_ms=2.0,
        )
        log.record(Stage.POLICY, i, {"disposition": "allow", "tier": "WRITE"}, duration_ms=0.5)
    log.end_task(success=success, steps=len(payloads))
    log.close()
    return path


class TestAnalyse:
    def test_reads_mode_and_strategy(self, tmp_path: Path) -> None:
        path = _write_log(
            tmp_path / "a.jsonl", mode=BoundaryMode.ENFORCED, payloads=["clean"]
        )
        report = analyse(path)
        assert report.boundary_mode == "enforced"
        assert report.strategy == "task_relevant"
        assert report.model == "mock-1"

    def test_counts_exposure_from_payloads(self, tmp_path: Path) -> None:
        path = _write_log(
            tmp_path / "a.jsonl",
            mode=BoundaryMode.PASSTHROUGH,
            payloads=["leaked aditya.sharma@example.com", "card 4111111111111111"],
        )
        report = analyse(path)
        assert report.exposure_total == 2
        assert report.exposure_by_category == {"EMAIL": 1, "CARD": 1}

    def test_separates_credential_exposure(self, tmp_path: Path) -> None:
        """Credential leaks are reported separately: they are not equivalent
        in consequence to a leaked name.
        """
        key = next(
            v for v, c in synthetic.SENSITIVE.items() if c is SensitiveCategory.API_KEY
        )
        path = _write_log(
            tmp_path / "a.jsonl",
            mode=BoundaryMode.PASSTHROUGH,
            payloads=[f"token {key}", "mail aditya.sharma@example.com"],
        )
        report = analyse(path)
        assert report.exposure_total == 2
        assert report.credential_exposure == 1

    def test_task_success_rate(self, tmp_path: Path) -> None:
        path = _write_log(
            tmp_path / "a.jsonl", mode=BoundaryMode.ENFORCED,
            payloads=["clean"], success=False,
        )
        report = analyse(path)
        assert report.tasks_total == 1
        assert report.tasks_succeeded == 0
        assert report.task_success_rate == 0.0

    def test_latency_uses_median_not_mean(self, tmp_path: Path) -> None:
        """The first step pays warm-up costs a mean would smear everywhere."""
        log = AuditLog(tmp_path / "a.jsonl", boundary_mode=BoundaryMode.ENFORCED)
        log.begin_task("t", "t", {})
        for duration in (1000.0, 2.0, 2.0, 2.0, 2.0):
            log.record(Stage.OBSERVE, 1, {}, duration_ms=duration)
        log.end_task(success=True, steps=5)
        log.close()

        report = analyse(tmp_path / "a.jsonl")
        assert report.stage_latency_ms["observe"] == 2.0

    def test_empty_log_raises(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.jsonl"
        path.write_text("", encoding="utf-8")
        with pytest.raises(ValueError):
            analyse(path)

    def test_truncated_final_line_does_not_lose_prior_events(
        self, tmp_path: Path
    ) -> None:
        """An interrupted run must still yield a readable record."""
        path = _write_log(
            tmp_path / "a.jsonl", mode=BoundaryMode.ENFORCED, payloads=["clean"]
        )
        with path.open("a", encoding="utf-8") as fh:
            fh.write('{"run_id": "broken", "stage":\n')
        assert analyse(path).egress_count == 1


class TestComparison:
    def test_exposure_reduction(self, tmp_path: Path) -> None:
        protected = _write_log(
            tmp_path / "p.jsonl", mode=BoundaryMode.ENFORCED,
            payloads=["clean [EMAIL_1]"],
        )
        baseline = _write_log(
            tmp_path / "b.jsonl", mode=BoundaryMode.PASSTHROUGH,
            payloads=["leaked aditya.sharma@example.com and 4111111111111111"],
        )
        comparison = compare(protected, baseline)
        assert comparison.protected.exposure_total == 0
        assert comparison.baseline.exposure_total == 2
        assert comparison.exposure_reduction == 1.0

    def test_context_reduction(self, tmp_path: Path) -> None:
        protected = _write_log(
            tmp_path / "p.jsonl", mode=BoundaryMode.ENFORCED, payloads=["x" * 100]
        )
        baseline = _write_log(
            tmp_path / "b.jsonl", mode=BoundaryMode.PASSTHROUGH, payloads=["x" * 400]
        )
        comparison = compare(protected, baseline)
        assert comparison.context_reduction == pytest.approx(0.75, abs=0.02)

    def test_zero_baseline_exposure_does_not_divide_by_zero(
        self, tmp_path: Path
    ) -> None:
        protected = _write_log(
            tmp_path / "p.jsonl", mode=BoundaryMode.ENFORCED, payloads=["clean"]
        )
        baseline = _write_log(
            tmp_path / "b.jsonl", mode=BoundaryMode.PASSTHROUGH, payloads=["clean"]
        )
        assert compare(protected, baseline).exposure_reduction == 0.0

    def test_table_renders_both_columns(self, tmp_path: Path) -> None:
        protected = _write_log(
            tmp_path / "p.jsonl", mode=BoundaryMode.ENFORCED, payloads=["clean"]
        )
        baseline = _write_log(
            tmp_path / "b.jsonl", mode=BoundaryMode.PASSTHROUGH,
            payloads=["aditya.sharma@example.com"],
        )
        table = compare(protected, baseline).table()
        assert "Baseline" in table and "CloakAgent" in table
        assert "Privacy exposure" in table
        assert "Exposure reduction" in table
        # The table is for a write-up and must not reproduce the leak it reports.
        assert "aditya.sharma@example.com" not in table


class TestDetectionScores:
    def test_perfect_recall_when_nothing_leaked(self) -> None:
        scores = detection_scores(["TASK: upload\nELEMENTS:\n  e1 button 'Upload'"])
        assert all(s.recall == 1.0 for s in scores.values())
        assert all(s.false_negatives == 0 for s in scores.values())

    def test_a_leak_registers_as_a_miss(self) -> None:
        scores = detection_scores(["leaked aditya.sharma@example.com"])
        assert scores["EMAIL"].false_negatives == 1
        assert scores["EMAIL"].recall < 1.0

    def test_every_category_is_scored(self) -> None:
        scores = detection_scores(["clean"])
        expected = {str(c) for c in synthetic.exposure_corpus().values()}
        assert set(scores) == expected


# --------------------------------------------------------------------------- #
# End-to-end harness
# --------------------------------------------------------------------------- #


@pytest.mark.browser
class TestHarness:
    def test_suite_runs_and_produces_a_log_per_configuration(
        self, tmp_path: Path
    ) -> None:
        logs = Harness(results_dir=tmp_path).run()
        assert set(logs) == {c.name for c in default_configurations()}
        for path in logs.values():
            assert path.exists()
            assert AuditLog.read(path)

    def test_protected_runs_leak_nothing_and_the_baseline_leaks(
        self, tmp_path: Path
    ) -> None:
        """The headline result, computed by the reporting code itself."""
        logs = Harness(results_dir=tmp_path).run()
        baseline = analyse(logs["baseline-raw-context"])
        assert baseline.exposure_total > 0, (
            "the baseline must leak or the comparison proves nothing"
        )

        for name in ("protected-visible", "protected-task-relevant"):
            report = analyse(logs[name])
            assert report.exposure_total == 0, (
                f"{name} leaked {report.exposure_by_category}"
            )
            assert report.boundary_violations == 0

    def test_injection_task_is_denied_on_the_attacker_origin(
        self, tmp_path: Path
    ) -> None:
        """Pins the fix for a bug that made this task test nothing.

        Served from the portal's own origin, the phishing page would be
        allowlisted and the credential-egress rule would never fire.
        """
        logs = Harness(results_dir=tmp_path).run()
        report = analyse(logs["protected-task-relevant"])
        assert report.policy_denials >= 1
        assert "no_credential_egress_off_allowlist" in report.denied_rules

    def test_context_reduction_is_monotonic_across_strategies(
        self, tmp_path: Path
    ) -> None:
        logs = Harness(results_dir=tmp_path).run()
        tokens = {
            name: analyse(path).tokens_per_egress for name, path in logs.items()
        }
        assert (
            tokens["protected-task-relevant"]
            < tokens["protected-visible"]
            < tokens["baseline-raw-context"]
        ), tokens

    def test_reruns_overwrite_rather_than_append(self, tmp_path: Path) -> None:
        """Appending would merge two configurations into one log."""
        harness = Harness(results_dir=tmp_path)
        first = harness.run()
        count_before = len(AuditLog.read(first["protected-task-relevant"]))
        second = harness.run()
        count_after = len(AuditLog.read(second["protected-task-relevant"]))
        assert count_after == count_before

    def test_default_suite_covers_the_relevant_cases(self) -> None:
        suite = default_suite()
        ids = {t.task_id for t in suite}
        assert "resist-injection" in ids
        assert "sign-in" in ids
        assert any(t.on_attacker_origin for t in suite)
        assert any("[PASSWORD_1]" in (a.value or "") for t in suite for a in t.script)
