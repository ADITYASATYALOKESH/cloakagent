"""Per-task change report: what was detected, cloaked, sent, and changed.

Written after every task the agent runs, so there is always a durable answer
to "what did CloakAgent do just now?" -- for the user reading it, and for the
system itself via `reports/index.jsonl`, one machine-readable line per task.

Built only from that task's audit events, never from live state. The report
therefore describes what was recorded, and cannot drift from the log.

Privacy rule: a report carries categories, counts, placeholders, element refs,
policy rule names, and hostnames -- nothing else. Model payloads, free-text
reasons, and executor error details are deliberately left out: in passthrough
mode the payload is raw page content, and error strings and reasons can quote a
typed value or a full URL. A report must be safe to keep, read, and share in a
way the audit log is not.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from cloakagent.audit.events import AuditEvent, Stage


class StepChange(BaseModel):
    """What happened in one step."""

    step: int
    host: str | None = None
    detections: int = 0
    detections_by_category: dict[str, int] = Field(default_factory=dict)
    ocr_detections: int = 0
    failed_detectors: list[str] = Field(default_factory=list)
    cloaked: bool | None = None
    detections_applied: int = 0
    withheld_visual_items: int = 0
    elements_seen: int | None = None
    elements_sent: int | None = None
    tokens_sent: int | None = None
    missing_context: bool = False
    action: str | None = None
    ref: str | None = None
    disposition: str | None = None
    rule: str | None = None
    approval: str | None = None
    executed: bool | None = None
    resolved_placeholders: list[str] = Field(default_factory=list)
    boundary_violation: list[str] = Field(default_factory=list)


class ChangeReport(BaseModel):
    """Everything one task detected, cloaked, sent, and changed."""

    run_id: str
    task_id: str
    task: str = ""
    started_at: str | None = None
    finished_at: str | None = None
    boundary_mode: str = ""
    strategy: str = ""
    model: str = ""
    adapter: str = ""

    success: bool | None = None
    steps: int = 0
    outcome: str = ""
    """How the task ended, as a category -- not the free-text reason, which can
    quote a value."""

    detections_total: int = 0
    detections_by_category: dict[str, int] = Field(default_factory=dict)
    ocr_detections: int = 0
    withheld_visual_items: int = 0
    failed_detectors: list[str] = Field(default_factory=list)

    placeholders: list[dict[str, Any]] = Field(default_factory=list)
    """Vault entries at the end of the task: placeholder, category, seeded."""

    model_calls: int = 0
    tokens_sent: int = 0
    hosts_visited: list[str] = Field(default_factory=list)

    actions_executed: int = 0
    actions_failed: int = 0
    policy_denials: list[str] = Field(default_factory=list)
    approvals: dict[str, int] = Field(
        default_factory=lambda: {"granted": 0, "declined": 0}
    )
    vault_resolutions: list[str] = Field(default_factory=list)
    vault_denials: int = 0
    boundary_violations: int = 0
    missing_context_reports: int = 0
    errors: list[str] = Field(default_factory=list)
    """Stages that raised -- the stage name only, never the message."""

    step_changes: list[StepChange] = Field(default_factory=list)

    # -- rendering --------------------------------------------------------- #

    def to_markdown(self) -> str:
        if self.success is None:
            status = "unfinished"
        else:
            status = "completed" if self.success else "did not complete"
        lines = [
            f"# CloakAgent change report — {self.task_id}",
            "",
            f"- **Task:** {self.task}",
            f"- **Run:** `{self.run_id}` · {self.started_at or '?'} → "
            f"{self.finished_at or '?'}",
            f"- **Result:** {status} in {self.steps} step(s) "
            f"({self.outcome or 'n/a'})",
            f"- **Configuration:** boundary `{self.boundary_mode}`, strategy "
            f"`{self.strategy}`, model `{self.model}` via `{self.adapter}`",
            "",
            "## Detected",
            "",
        ]
        if self.detections_by_category:
            lines += ["| Category | Detections |", "|---|---:|"]
            lines += [
                f"| {cat} | {n} |"
                for cat, n in sorted(self.detections_by_category.items())
            ]
        else:
            lines.append("Nothing sensitive was detected.")
        ocr_line = (
            f"OCR detections: {self.ocr_detections} · withheld (pixel-only): "
            f"{self.withheld_visual_items}"
        )
        if self.failed_detectors:
            ocr_line += (
                " · **failed detectors (their text was treated as sensitive):** "
                + ", ".join(self.failed_detectors)
            )
        lines += ["", ocr_line, "", "## Cloaked", ""]
        if self.placeholders:
            lines += ["| Placeholder | Category | Source |", "|---|---|---|"]
            lines += [
                f"| `{p['placeholder']}` | {p['category']} | "
                f"{'authorized by user' if p.get('seeded') else 'seen on page'} |"
                for p in self.placeholders
            ]
        else:
            lines.append("No values were placed in the vault.")
        lines += [
            "",
            "## Sent to the model",
            "",
            f"{self.model_calls} call(s), ~{self.tokens_sent:,} tokens. "
            f"Boundary violations blocked: {self.boundary_violations}. "
            f"Missing-context reports: {self.missing_context_reports}.",
            "",
            "## Changed",
            "",
            f"- Actions executed: {self.actions_executed} "
            f"(failed: {self.actions_failed})",
            f"- Hosts: {', '.join(self.hosts_visited) or 'none'}",
            "- Protected values filled in: "
            + (", ".join(f"`{p}`" for p in self.vault_resolutions) or "none")
            + f" · refused by the vault: {self.vault_denials}",
            f"- Policy denials: {', '.join(self.policy_denials) or 'none'} · "
            f"approvals granted {self.approvals['granted']}, declined "
            f"{self.approvals['declined']}",
        ]
        if self.errors:
            lines.append(f"- Errors in stages: {', '.join(self.errors)}")
        lines += [
            "",
            "## Step by step",
            "",
            "| Step | Host | Detected | Elements sent | Action | Policy | Result |",
            "|---:|---|---:|---|---|---|---|",
        ]
        lines += [_step_row(s) for s in self.step_changes]
        lines += [
            "",
            "_Built from the audit log. Contains no sensitive values: only "
            "categories, counts, placeholders, element refs, rule names and "
            "hostnames._",
            "",
        ]
        return "\n".join(lines)

    def index_entry(self) -> dict[str, Any]:
        """The one-line summary appended to `reports/index.jsonl`."""
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "finished_at": self.finished_at,
            "success": self.success,
            "outcome": self.outcome,
            "steps": self.steps,
            "strategy": self.strategy,
            "detections_by_category": self.detections_by_category,
            "placeholders": [p["placeholder"] for p in self.placeholders],
            "actions_executed": self.actions_executed,
            "vault_resolutions": self.vault_resolutions,
            "policy_denials": self.policy_denials,
            "boundary_violations": self.boundary_violations,
            "hosts_visited": self.hosts_visited,
        }


def _step_row(s: StepChange) -> str:
    sent = (
        f"{s.elements_sent}/{s.elements_seen}" if s.elements_sent is not None else "—"
    )
    action = f"{s.action} {s.ref or ''}".strip() if s.action else "—"
    policy = (
        "blocked at boundary" if s.boundary_violation else (s.disposition or "—")
    )
    if s.rule:
        policy += f" ({s.rule})"
    if s.approval:
        policy += f", approval {s.approval}"
    result = "—" if s.executed is None else ("ok" if s.executed else "failed")
    if s.resolved_placeholders:
        result += " · filled " + ", ".join(f"`{p}`" for p in s.resolved_placeholders)
    if s.missing_context:
        result += " · missing context"
    return (
        f"| {s.step} | {s.host or '—'} | {s.detections} | {sent} | "
        f"{action} | {policy} | {result} |"
    )


# --------------------------------------------------------------------------- #
# Building
# --------------------------------------------------------------------------- #


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="seconds")


def _add(into: dict[str, int], counts: dict[str, Any]) -> None:
    for key, value in counts.items():
        into[str(key)] = into.get(str(key), 0) + int(value)


def build_change_report(events: list[AuditEvent]) -> ChangeReport:
    """Build the report for one task from its audit events.

    `events` should be one task's events, TASK_START through TASK_END. Only the
    fields named in the module docstring are read; in particular the EGRESS
    payload never is.
    """
    if not events:
        raise ValueError("No audit events to report on.")

    first = events[0]
    report = ChangeReport(
        run_id=first.run_id,
        task_id=first.task_id,
        boundary_mode=str(first.boundary_mode),
        strategy=str(first.strategy) if first.strategy else "",
        started_at=_iso(first.timestamp),
    )
    steps: dict[int, StepChange] = {}

    def at(step: int) -> StepChange:
        return steps.setdefault(step, StepChange(step=step))

    vault_entries: dict[str, dict[str, Any]] = {}
    vault_denied = 0
    failed: set[str] = set()

    for e in events:
        d = e.data
        if e.stage is Stage.TASK_START:
            report.task = str(d.get("task", ""))
            config = d.get("config") or {}
            report.model = str(config.get("model", ""))
            report.adapter = str(config.get("adapter", ""))
            report.started_at = _iso(e.timestamp)
        elif e.stage is Stage.TASK_END:
            report.success = bool(d.get("success"))
            report.steps = int(d.get("steps") or 0)
            report.finished_at = _iso(e.timestamp)
        elif e.stage is Stage.OBSERVE:
            s = at(e.step)
            s.host = d.get("host")
            if s.host and s.host not in report.hosts_visited:
                report.hosts_visited.append(s.host)
            s.elements_seen = d.get("elements")
        elif e.stage is Stage.DETECT:
            s = at(e.step)
            s.detections = int(d.get("detections") or 0)
            s.detections_by_category = {
                str(k): int(v) for k, v in (d.get("by_category") or {}).items()
            }
            s.ocr_detections = int(d.get("ocr_detections") or 0)
            s.failed_detectors = [str(f) for f in d.get("failed_detectors") or []]
            report.detections_total += s.detections
            report.ocr_detections += s.ocr_detections
            _add(report.detections_by_category, s.detections_by_category)
            failed.update(s.failed_detectors)
        elif e.stage is Stage.CLOAK:
            s = at(e.step)
            s.cloaked = d.get("cloaked")
            s.detections_applied = int(d.get("detections_applied") or 0)
            s.withheld_visual_items = int(d.get("withheld_visual_items") or 0)
            report.withheld_visual_items += s.withheld_visual_items
            vault = d.get("vault") or {}
            vault_denied = max(vault_denied, int(vault.get("denied_resolutions") or 0))
            for entry in vault.get("placeholders") or []:
                if entry.get("placeholder"):
                    vault_entries[str(entry["placeholder"])] = {
                        "placeholder": str(entry["placeholder"]),
                        "category": str(entry.get("category", "")),
                        "seeded": bool(entry.get("seeded")),
                    }
        elif e.stage is Stage.MINIMIZE:
            at(e.step).elements_sent = d.get("elements_out")
        elif e.stage is Stage.EGRESS:
            tokens = int(d.get("tokens_est") or 0)
            at(e.step).tokens_sent = tokens
            report.model_calls += 1
            report.tokens_sent += tokens
        elif e.stage is Stage.BOUNDARY_VIOLATION:
            at(e.step).boundary_violation = [str(c) for c in d.get("categories") or []]
            report.boundary_violations += 1
        elif e.stage is Stage.LLM_RESPONSE:
            s = at(e.step)
            s.missing_context = bool(d.get("missing_context"))
            report.missing_context_reports += int(s.missing_context)
        elif e.stage is Stage.POLICY:
            s = at(e.step)
            s.action = d.get("action")
            s.ref = d.get("ref")
            s.disposition = d.get("disposition")
            s.rule = d.get("rule")
            if s.disposition == "deny" and s.rule:
                report.policy_denials.append(str(s.rule))
        elif e.stage is Stage.APPROVAL:
            granted = bool(d.get("granted"))
            at(e.step).approval = (
                ("granted (remembered)" if d.get("source") == "grant" else "granted")
                if granted
                else "declined"
            )
            report.approvals["granted" if granted else "declined"] += 1
        elif e.stage is Stage.EXECUTE:
            if "ok" not in d:
                # A terminal action (done/abort): nothing was executed.
                report.outcome = str(d.get("action", ""))
                continue
            s = at(e.step)
            s.executed = bool(d["ok"])
            s.resolved_placeholders = [
                str(p) for p in d.get("resolved_placeholders") or []
            ]
            report.actions_executed += 1
            report.actions_failed += int(not s.executed)
        elif e.stage is Stage.VAULT_RESOLVE:
            report.vault_resolutions += [str(p) for p in d.get("placeholders") or []]
        elif e.stage is Stage.VAULT_DENIED:
            report.vault_denials += 1
        elif e.stage is Stage.ERROR:
            report.errors.append(str(d.get("stage", "unknown")))

    if not report.outcome and report.success is not None:
        if report.boundary_violations:
            report.outcome = "boundary_violation"
        elif report.errors:
            report.outcome = "error"
        elif not report.success:
            report.outcome = "stopped"
    report.failed_detectors = sorted(failed)
    report.vault_denials = max(report.vault_denials, vault_denied)
    report.placeholders = sorted(
        vault_entries.values(), key=lambda p: p["placeholder"]
    )
    report.step_changes = [steps[k] for k in sorted(steps) if k > 0]
    return report


def task_events(path: Path | str, run_id: str, task_id: str) -> list[AuditEvent]:
    """The events of the most recent task `task_id` in run `run_id`."""
    from cloakagent.audit.log import AuditLog

    events = [
        e for e in AuditLog.read(path) if e.run_id == run_id and e.task_id == task_id
    ]
    starts = [i for i, e in enumerate(events) if e.stage is Stage.TASK_START]
    return events[starts[-1]:] if starts else events


def write_change_report(
    report: ChangeReport, directory: Path | str
) -> dict[str, Path]:
    """Write `<run>-<task>.json` and `.md`, and append to `index.jsonl`."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    safe_task = "".join(c if c.isalnum() or c in "-_" else "_" for c in report.task_id)
    stem = f"{report.run_id}-{safe_task}"

    paths = {
        "json": out / f"{stem}.json",
        "markdown": out / f"{stem}.md",
        "index": out / "index.jsonl",
    }
    paths["json"].write_text(report.model_dump_json(indent=2), encoding="utf-8")
    paths["markdown"].write_text(report.to_markdown(), encoding="utf-8")
    with paths["index"].open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(report.index_entry()) + "\n")
    return paths
