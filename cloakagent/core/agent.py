"""The agent loop.

One step is: observe, detect, cloak, minimize, cross the boundary, reason,
validate, approve if required, resolve, execute, record. Every stage is timed
into the audit log, which is where the latency-overhead metric comes from.

The loop fails closed. A boundary violation, a vault refusal, or a policy denial
ends the step without acting; none of them is retried with a weaker guarantee.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cloakagent.audit.change_report import (
    build_change_report,
    task_events,
    write_change_report,
)
from cloakagent.audit.events import Stage
from cloakagent.audit.log import AuditLog
from cloakagent.core.errors import (
    BoundaryViolation,
    LLMError,
    PerceptionError,
    StepBudgetExhausted,
)
from cloakagent.core.types import (
    ActionType,
    BoundaryMode,
    Disposition,
    MinimizationStrategy,
)
from cloakagent.execute.executor import ActionExecutor
from cloakagent.llm.base import LLMAdapter
from cloakagent.perception.browser import BrowserObserver
from cloakagent.policy.approval import ApprovalHandler, ConsoleApproval
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.rules import Policy
from cloakagent.privacy.boundary import PrivacyBoundary
from cloakagent.privacy.cloak import Cloaker
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.ocr import OcrDetector
from cloakagent.privacy.minimize import Minimizer
from cloakagent.privacy.vault import Vault


@dataclass
class TaskResult:
    """The outcome of one task."""

    task: str
    success: bool
    steps: int
    reason: str = ""
    history: list[str] = field(default_factory=list)
    boundary_violations: int = 0
    approvals_requested: int = 0
    policy_denials: int = 0
    egress_tokens: int = 0

    def summary(self) -> dict[str, Any]:
        return {
            "task": self.task,
            "success": self.success,
            "steps": self.steps,
            "reason": self.reason,
            "boundary_violations": self.boundary_violations,
            "approvals_requested": self.approvals_requested,
            "policy_denials": self.policy_denials,
            "egress_tokens": self.egress_tokens,
        }


class AgentCore:
    """Runs the perception -> reasoning -> validation -> execution loop."""

    def __init__(
        self,
        *,
        observer: BrowserObserver,
        pipeline: DetectorPipeline,
        vault: Vault,
        boundary: PrivacyBoundary,
        minimizer: Minimizer,
        adapter: LLMAdapter,
        policy: Policy,
        audit: AuditLog,
        approval: ApprovalHandler | None = None,
        ocr: OcrDetector | None = None,
        upload_paths: dict[str, str] | None = None,
        report_dir: Path | str | None = None,
        write_reports: bool = True,
    ) -> None:
        self.observer = observer
        self.pipeline = pipeline
        self.vault = vault
        self.boundary = boundary
        self.minimizer = minimizer
        self.adapter = adapter
        self.policy = policy
        self.audit = audit
        self.ocr = ocr

        self.cloaker = Cloaker(vault)
        self.engine = PolicyEngine(policy, vault)
        self.approval = approval or ConsoleApproval(vault)
        self.executor = ActionExecutor(observer, vault, upload_paths=upload_paths)

        self.history: list[str] = []
        self.notes: list[str] = []
        self.approvals_requested = 0

        # A change report is written after every task, next to the audit log
        # unless told otherwise. See `cloakagent/audit/change_report.py`.
        self.write_reports = write_reports
        self.report_dir = (
            Path(report_dir) if report_dir else self.audit.path.parent / "reports"
        )
        self.last_report: dict[str, Path] | None = None
        self.report_error: str | None = None

    # -- public ------------------------------------------------------------ #

    def run(self, task: str, *, task_id: str = "task", start_url: str | None = None) -> TaskResult:
        """Run `task` to completion, denial, or budget exhaustion."""
        self.audit.begin_task(task_id, task, self._config())
        self.history.clear()
        self.notes.clear()
        self.approvals_requested = 0

        if start_url:
            self.observer.navigate(start_url)

        try:
            result = self._loop(task)
        except StepBudgetExhausted as exc:
            result = self._result(task, False, self.policy.max_steps, str(exc))
        except PerceptionError as exc:
            result = self._result(task, False, 0, f"Perception failed: {exc}")

        self.audit.end_task(
            success=result.success, steps=result.steps, reason=result.reason
        )
        self._write_report(task_id)
        return result

    def _write_report(self, task_id: str) -> None:
        """Write this task's change report from the audit log just recorded.

        A reporting failure must never turn a completed task into a failed one,
        so it is kept on `report_error` rather than raised.
        """
        self.last_report = None
        self.report_error = None
        if not self.write_reports:
            return
        try:
            events = task_events(self.audit.path, self.audit.run_id, task_id)
            self.last_report = write_change_report(
                build_change_report(events), self.report_dir
            )
        except Exception as exc:  # pragma: no cover - defensive
            self.report_error = f"{type(exc).__name__}: {exc}"

    def _loop(self, task: str) -> TaskResult:
        for step in range(1, self.policy.max_steps + 1):
            terminal = self._step(task, step)
            if terminal is not None:
                return terminal

        raise StepBudgetExhausted(
            f"Used all {self.policy.max_steps} steps without completing the task."
        )

    # -- one step ---------------------------------------------------------- #

    def _step(self, task: str, step: int) -> TaskResult | None:
        """Run one step. Returns a result only when the task has ended."""

        # 1. Observe -- stays entirely on-device.
        with self.audit.timed(Stage.OBSERVE, step) as rec:
            observation = self.observer.observe()
            rec["host"] = observation.host
            rec["elements"] = len(observation.elements)
            rec["dom_chars"] = len(observation.dom_text)
            rec["screenshot"] = observation.screenshot is not None

        # 2. Detect.
        with self.audit.timed(Stage.DETECT, step) as rec:
            scan = self.pipeline.scan(observation)
            ocr_detections = []
            if self.ocr is not None and observation.screenshot:
                ocr_detections = self.ocr.scan_image(observation.screenshot)
            rec.update(scan.audit_view())
            rec["ocr_detections"] = len(ocr_detections)

        # 3. Cloak -- unless this is the raw-context baseline.
        #
        # Passthrough has to skip cloaking, not merely skip the egress re-scan.
        # A baseline whose values were still replaced with placeholders would
        # expose almost nothing, and the comparison the evaluation rests on would
        # measure a difference that was not there.
        with self.audit.timed(Stage.CLOAK, step) as rec:
            if self.boundary.mode is BoundaryMode.PASSTHROUGH:
                manifest = Cloaker.passthrough(observation)
                rec["cloaked"] = False
            else:
                manifest = self.cloaker.apply(
                    observation, scan, ocr_detections=ocr_detections
                )
                rec["cloaked"] = True
            rec["detections_applied"] = manifest.detections_applied
            rec["withheld_visual_items"] = manifest.withheld_visual_items
            rec["vault"] = self.vault.audit_view()

        # 4. Minimize.
        with self.audit.timed(Stage.MINIMIZE, step) as rec:
            context = self.minimizer.select(
                manifest, task, step, history=self.history, notes=self.notes
            )
            rec["strategy"] = str(context.strategy)
            rec["elements_in"] = len(manifest.elements)
            rec["elements_out"] = len(context.elements)

        self.notes.clear()

        # 5. Cross the boundary, then reason. A violation ends the step with
        #    nothing transmitted.
        try:
            with self.audit.timed(Stage.EGRESS, step) as rec:
                payload = self.boundary.send(context)
                rec["chars"] = len(payload)
                rec["tokens_est"] = max(1, len(payload) // 4)
                # Captured so the evaluation can count exposure over the exact
                # bytes that crossed, rather than a reconstruction of them.
                rec["payload"] = payload
        except BoundaryViolation as exc:
            self.audit.record(
                Stage.BOUNDARY_VIOLATION,
                step,
                {"categories": exc.categories, "stage": exc.stage},
            )
            return self._result(
                task, False, step,
                "Egress blocked: the sanitized context still contained sensitive data.",
            )

        # 6. Reason.
        try:
            with self.audit.timed(Stage.LLM_RESPONSE, step) as rec:
                result = self.adapter.propose(context)
                rec.update(result.audit_view())
        except LLMError as exc:
            self.audit.record(Stage.ERROR, step, {"error": str(exc), "stage": "llm"})
            return self._result(task, False, step, f"Reasoning failed: {exc}")

        proposal = result.proposal
        if result.refused:
            return self._result(task, False, step, "The model declined the request.")

        # 7. Validate.
        with self.audit.timed(Stage.POLICY, step) as rec:
            decision = self.engine.evaluate(proposal, context)
            rec.update(
                {
                    "action": str(proposal.action),
                    "ref": proposal.ref,
                    "tier": str(decision.tier),
                    "disposition": str(decision.disposition),
                    "rule": decision.rule,
                    "reason": decision.reason,
                }
            )

        if decision.disposition is Disposition.DENY:
            self.history.append(f"{proposal.describe()} -> DENIED ({decision.rule})")
            # Denial is feedback, not failure: the model is told, and may choose
            # a different action next step.
            self.notes.append(
                f"Your previous action was denied by local policy: {decision.reason}"
            )
            return None

        # 8. Approve if required.
        if decision.disposition is Disposition.REQUIRE_APPROVAL:
            origin = self.observer.current_host()
            self.approvals_requested += 1
            granted = self.approval.request(proposal, decision, origin)
            self.audit.record(
                Stage.APPROVAL,
                step,
                {
                    "granted": granted,
                    "tier": str(decision.tier),
                    "handler": getattr(self.approval, "name", type(self.approval).__name__),
                    "action": proposal.describe(),
                },
            )
            if not granted:
                self.history.append(f"{proposal.describe()} -> declined by user")
                self.notes.append("The user declined your previous action.")
                return None

        # 9. Terminal actions end the task before any execution.
        if proposal.action is ActionType.DONE:
            self.audit.record(Stage.EXECUTE, step, {"action": "done"})
            return self._result(task, True, step, proposal.reasoning or "Task complete.")
        if proposal.action is ActionType.ABORT:
            self.audit.record(Stage.EXECUTE, step, {"action": "abort"})
            return self._result(
                task, False, step, proposal.reasoning or "The agent aborted."
            )

        # 10. Execute, resolving protected values at the last moment.
        with self.audit.timed(Stage.EXECUTE, step) as rec:
            outcome = self.executor.run(proposal)
            rec.update(outcome.audit_view())

        if outcome.resolved_placeholders:
            self.audit.record(
                Stage.VAULT_RESOLVE,
                step,
                {
                    "placeholders": outcome.resolved_placeholders,
                    "origin": self.observer.current_host(),
                },
            )

        self.engine.record_action(self.observer.current_host())
        self.history.append(
            f"{proposal.describe()} -> {'ok' if outcome.ok else 'failed'}"
        )
        if not outcome.ok:
            self.notes.append(
                f"Your previous action did not succeed: {outcome.detail}"
            )

        return None

    # -- helpers ----------------------------------------------------------- #

    def _result(self, task: str, success: bool, steps: int, reason: str) -> TaskResult:
        return TaskResult(
            task=task,
            success=success,
            steps=steps,
            reason=reason,
            history=list(self.history),
            boundary_violations=self.boundary.violation_count,
            approvals_requested=self.approvals_requested,
            policy_denials=len(self.engine.denied),
            egress_tokens=self.boundary.total_tokens_est,
        )

    def _config(self) -> dict[str, Any]:
        """The full configuration, recorded once per task.

        A result that cannot be attributed to the settings that produced it is
        not a result, so this is written before any step runs.
        """
        return {
            "boundary_mode": str(self.boundary.mode),
            "strategy": str(self.minimizer.strategy),
            "top_k": self.minimizer.top_k,
            "adapter": getattr(self.adapter, "name", "unknown"),
            "model": getattr(self.adapter, "model", "unknown"),
            "approval_handler": getattr(
                self.approval, "name", type(self.approval).__name__
            ),
            "ocr_enabled": self.ocr is not None and self.ocr.available,
            "policy": self.policy.audit_view(),
            "detectors": {
                "text": [d.name for d in self.pipeline.text_detectors],
                "element": [d.name for d in self.pipeline.element_detectors],
            },
        }


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #


def build_agent(
    *,
    adapter: LLMAdapter,
    policy: Policy,
    audit_path: Path | str,
    # Not plain TASK_RELEVANT: the sufficiency evaluation shows it cannot
    # complete a task whose key fact is stated only in prose.
    strategy: MinimizationStrategy = MinimizationStrategy.TASK_RELEVANT_TEXT,
    boundary_mode: BoundaryMode = BoundaryMode.ENFORCED,
    headless: bool = True,
    enable_ner: bool = False,
    enable_ocr: bool = False,
    approval: ApprovalHandler | None = None,
    seed_values: dict[Any, str] | None = None,
    upload_paths: dict[str, str] | None = None,
    top_k: int = 25,
    report_dir: Path | str | None = None,
) -> AgentCore:
    """Assemble a full agent.

    `enable_ner` and `enable_ocr` default off: both carry heavy optional
    dependencies, and the structural and pattern layers are useful without them.
    Turning them on is a decision the audit log records.
    """
    from cloakagent.privacy.detectors.entropy import EntropyDetector
    from cloakagent.privacy.detectors.patterns import PatternDetector
    from cloakagent.privacy.detectors.structural import StructuralDetector

    text_detectors: list[Any] = [PatternDetector(), EntropyDetector()]
    if enable_ner:
        from cloakagent.privacy.detectors.ner import NerDetector

        ner = NerDetector()
        if ner.available:
            text_detectors.append(ner)

    pipeline = DetectorPipeline(
        text_detectors=text_detectors,
        element_detectors=[StructuralDetector()],
    )

    ocr = None
    if enable_ocr:
        candidate = OcrDetector(pipeline)
        ocr = candidate if candidate.available else None

    vault = Vault(allowed_origins=set(policy.allowed_origins))
    if seed_values:
        Cloaker(vault).seed(seed_values)

    observer = BrowserObserver(
        headless=headless, capture_screenshots=ocr is not None
    )
    observer.start()

    audit = AuditLog(audit_path, boundary_mode=boundary_mode, strategy=strategy)

    return AgentCore(
        observer=observer,
        pipeline=pipeline,
        vault=vault,
        boundary=PrivacyBoundary(pipeline, mode=boundary_mode),
        minimizer=Minimizer(strategy, top_k=top_k),
        adapter=adapter,
        policy=policy,
        audit=audit,
        approval=approval,
        ocr=ocr,
        upload_paths=upload_paths,
        report_dir=report_dir,
    )
