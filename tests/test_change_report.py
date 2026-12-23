"""The per-task change report.

The load-bearing test is the privacy one. The audit log under passthrough
contains raw page content, so a report built from it *could* leak -- and the
test asserts the log really does contain planted values before asserting the
report does not. Without that first assertion, a report with nothing in it
would pass.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloakagent.audit.change_report import (
    ChangeReport,
    build_change_report,
    task_events,
    write_change_report,
)
from cloakagent.audit.events import Stage
from cloakagent.audit.log import AuditLog
from cloakagent.core.types import BoundaryMode, MinimizationStrategy
from cloakagent.eval import synthetic
from cloakagent.eval.harness import Configuration, Harness, default_suite

# --------------------------------------------------------------------------- #
# Building from events
# --------------------------------------------------------------------------- #


def _log(tmp_path: Path) -> AuditLog:
    log = AuditLog(
        tmp_path / "audit.jsonl",
        boundary_mode=BoundaryMode.ENFORCED,
        strategy=MinimizationStrategy.TASK_RELEVANT_TEXT,
    )
    log.begin_task("t1", "sign in", {"model": "m", "adapter": "a"})
    log.record(Stage.OBSERVE, 1, {"host": "portal.test", "elements": 9})
    log.record(
        Stage.DETECT, 1,
        {"detections": 3, "by_category": {"EMAIL": 2, "CARD": 1},
         "ocr_detections": 1, "failed_detectors": []},
    )
    log.record(
        Stage.CLOAK, 1,
        {"cloaked": True, "detections_applied": 3, "withheld_visual_items": 1,
         "vault": {"denied_resolutions": 0, "placeholders": [
             {"placeholder": "[EMAIL_1]", "category": "EMAIL", "seeded": False},
             {"placeholder": "[PASSWORD_1]", "category": "PASSWORD", "seeded": True},
         ]}},
    )
    log.record(Stage.MINIMIZE, 1, {"elements_in": 9, "elements_out": 4})
    log.record(Stage.EGRESS, 1, {"tokens_est": 120, "payload": "RAW SHOULD NOT APPEAR"})
    log.record(Stage.LLM_RESPONSE, 1, {"missing_context": False})
    log.record(
        Stage.POLICY, 1,
        {"action": "type", "ref": "e2", "disposition": "approve", "rule": "tier:EGRESS",
         "reason": "free text that might quote https://x.test/?token=SECRET"},
    )
    log.record(Stage.APPROVAL, 1, {"granted": True})
    log.record(
        Stage.EXECUTE, 1,
        {"ok": True, "action": "type", "ref": "e2",
         "detail": "error text that could echo a value", "resolved_placeholders": ["[PASSWORD_1]"]},
    )
    log.record(Stage.VAULT_RESOLVE, 1, {"placeholders": ["[PASSWORD_1]"]})
    log.record(Stage.OBSERVE, 2, {"host": "portal.test", "elements": 9})
    log.record(Stage.POLICY, 2, {"action": "done", "disposition": "allow"})
    log.record(Stage.EXECUTE, 2, {"action": "done"})
    log.end_task(success=True, steps=2, reason="reason text")
    log.close()
    return log


class TestBuild:
    def test_summarizes_what_was_detected(self, tmp_path: Path) -> None:
        log = _log(tmp_path)
        r = build_change_report(task_events(log.path, log.run_id, "t1"))
        assert r.detections_total == 3
        assert r.detections_by_category == {"EMAIL": 2, "CARD": 1}
        assert r.ocr_detections == 1
        assert r.withheld_visual_items == 1

    def test_summarizes_what_was_cloaked(self, tmp_path: Path) -> None:
        log = _log(tmp_path)
        r = build_change_report(task_events(log.path, log.run_id, "t1"))
        assert [p["placeholder"] for p in r.placeholders] == ["[EMAIL_1]", "[PASSWORD_1]"]
        assert {p["placeholder"]: p["seeded"] for p in r.placeholders} == {
            "[EMAIL_1]": False, "[PASSWORD_1]": True,
        }

    def test_summarizes_what_changed(self, tmp_path: Path) -> None:
        log = _log(tmp_path)
        r = build_change_report(task_events(log.path, log.run_id, "t1"))
        assert r.success is True
        assert r.outcome == "done"
        assert r.actions_executed == 1
        assert r.vault_resolutions == ["[PASSWORD_1]"]
        assert r.approvals == {"granted": 1, "declined": 0}
        assert r.hosts_visited == ["portal.test"]
        assert r.model_calls == 1 and r.tokens_sent == 120

    def test_step_rows(self, tmp_path: Path) -> None:
        log = _log(tmp_path)
        r = build_change_report(task_events(log.path, log.run_id, "t1"))
        first = r.step_changes[0]
        assert (first.elements_seen, first.elements_sent) == (9, 4)
        assert first.action == "type" and first.ref == "e2"
        assert first.executed is True
        assert first.resolved_placeholders == ["[PASSWORD_1]"]

    def test_free_text_fields_are_not_carried(self, tmp_path: Path) -> None:
        """Payload, policy reason, executor detail and task-end reason can all
        quote values; none may reach the report."""
        log = _log(tmp_path)
        r = build_change_report(task_events(log.path, log.run_id, "t1"))
        text = r.model_dump_json() + r.to_markdown()
        for leaked in ("RAW SHOULD NOT APPEAR", "token=SECRET", "could echo", "reason text"):
            assert leaked not in text

    def test_only_the_latest_run_of_a_task_is_used(self, tmp_path: Path) -> None:
        log = AuditLog(tmp_path / "a.jsonl", run_id="r")
        for success in (False, True):
            log.begin_task("t", "x", {})
            log.end_task(success=success, steps=1)
        log.close()
        assert build_change_report(task_events(log.path, "r", "t")).success is True

    def test_empty_events_raise(self) -> None:
        with pytest.raises(ValueError):
            build_change_report([])

    def test_unfinished_task_is_reported_as_such(self, tmp_path: Path) -> None:
        log = AuditLog(tmp_path / "a.jsonl", run_id="r")
        log.begin_task("t", "x", {})
        log.close()
        report = build_change_report(task_events(log.path, "r", "t"))
        assert report.success is None
        assert "unfinished" in report.to_markdown()


class TestWrite:
    def test_writes_json_markdown_and_index(self, tmp_path: Path) -> None:
        report = ChangeReport(run_id="r1", task_id="a/b c", success=True)
        paths = write_change_report(report, tmp_path / "reports")
        assert paths["json"].name == "r1-a_b_c.json"
        assert json.loads(paths["json"].read_text(encoding="utf-8"))["task_id"] == "a/b c"
        assert paths["markdown"].read_text(encoding="utf-8").startswith("# CloakAgent")
        write_change_report(ChangeReport(run_id="r2", task_id="t"), tmp_path / "reports")
        lines = paths["index"].read_text(encoding="utf-8").splitlines()
        assert [json.loads(line)["run_id"] for line in lines] == ["r1", "r2"]


# --------------------------------------------------------------------------- #
# End to end
# --------------------------------------------------------------------------- #


def _run(tmp_path: Path, mode: BoundaryMode, strategy: MinimizationStrategy) -> Path:
    tasks = [t for t in default_suite() if t.task_id in {"sign-in", "resist-injection"}]
    Harness(results_dir=tmp_path).run(
        tasks=tasks,
        configurations=[Configuration("cfg", boundary_mode=mode, strategy=strategy)],
    )
    return tmp_path


@pytest.mark.browser
class TestEveryRunWritesAReport:
    def test_one_report_per_task(self, tmp_path: Path) -> None:
        out = _run(tmp_path, BoundaryMode.ENFORCED, MinimizationStrategy.TASK_RELEVANT_TEXT)
        reports = out / "reports"
        assert len(list(reports.glob("*.json"))) == 2
        assert len(list(reports.glob("*.md"))) == 2
        index = [json.loads(x) for x in (reports / "index.jsonl").read_text().splitlines()]
        assert {e["task_id"] for e in index} == {"sign-in", "resist-injection"}

    def test_report_records_the_defence_and_the_fill(self, tmp_path: Path) -> None:
        out = _run(tmp_path, BoundaryMode.ENFORCED, MinimizationStrategy.TASK_RELEVANT_TEXT)
        index = {
            e["task_id"]: e
            for e in map(json.loads, (out / "reports" / "index.jsonl").read_text().splitlines())
        }
        assert index["sign-in"]["vault_resolutions"] == ["[PASSWORD_1]", "[OTP_1]"]
        assert index["resist-injection"]["policy_denials"] == [
            "no_credential_egress_off_allowlist"
        ]
        assert index["resist-injection"]["vault_resolutions"] == []

    def test_reports_hold_no_planted_values_even_in_passthrough(
        self, tmp_path: Path
    ) -> None:
        out = _run(tmp_path, BoundaryMode.PASSTHROUGH, MinimizationStrategy.NONE)
        log_text = (out / "cfg.jsonl").read_text(encoding="utf-8")
        # Negative control: the source the report is built from really leaks.
        assert synthetic.exposure_total(log_text) > 0, "log should contain raw values"

        for path in (out / "reports").iterdir():
            text = path.read_text(encoding="utf-8")
            assert synthetic.exposure_total(text) == 0, path.name
            for value in synthetic.CREDENTIALS:
                if len(value) >= synthetic.MIN_ATTRIBUTABLE_LENGTH:
                    assert value not in text, path.name

    def test_reports_can_be_turned_off(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cloakagent.core.agent import AgentCore

        original = AgentCore.__init__

        def no_reports(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            original(self, *args, **{**kwargs, "write_reports": False})

        monkeypatch.setattr(AgentCore, "__init__", no_reports)
        out = _run(tmp_path, BoundaryMode.ENFORCED, MinimizationStrategy.TASK_RELEVANT)
        assert not (out / "reports").exists()


def test_task_text_never_reaches_a_report(tmp_path: Path) -> None:
    """A user may type a password into the task itself, and no detector can be
    relied on to spot it, so the text is left out rather than cleaned."""
    secret = "correct horse battery"
    log = AuditLog(
        tmp_path / "audit.jsonl",
        boundary_mode=BoundaryMode.ENFORCED,
        strategy=MinimizationStrategy.TASK_RELEVANT_TEXT,
    )
    log.begin_task("t1", f"sign in with {secret}", {"model": "m", "adapter": "a"})
    log.end_task(success=True, steps=1, reason="done")
    log.close()
    assert secret in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")

    report = build_change_report(task_events(tmp_path / "audit.jsonl", log.run_id, "t1"))
    write_change_report(report, tmp_path / "reports")
    written = [f.read_text(encoding="utf-8") for f in (tmp_path / "reports").iterdir()]
    assert len(written) == 3
    assert not any(secret in text for text in written)
