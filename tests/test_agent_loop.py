"""End-to-end tests: real browser, real fixture sites, scripted model.

`MockLLM` fixes the reasoning step so a failure here points at the loop rather
than at model variance. Everything else is the real thing -- real Playwright,
real detection, real policy, real vault.

The exposure assertions are the project's central result expressed as tests:
run the same task with the boundary enforced and in passthrough, and compare
what reached the model.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cloakagent.audit.events import Stage
from cloakagent.audit.log import AuditLog
from cloakagent.core.agent import AgentCore
from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    BoundaryMode,
    MinimizationStrategy,
    SensitiveCategory,
)
from cloakagent.eval import synthetic
from cloakagent.eval.fixtures import FixtureServer
from cloakagent.execute.executor import ActionExecutor
from cloakagent.llm.mock import MockLLM
from cloakagent.perception.browser import BrowserObserver
from cloakagent.policy.approval import AutoApprove, AutoDeny, ScriptedApproval
from cloakagent.policy.engine import PolicyEngine
from cloakagent.policy.rules import Policy
from cloakagent.privacy.boundary import PrivacyBoundary
from cloakagent.privacy.cloak import Cloaker
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.entropy import EntropyDetector
from cloakagent.privacy.detectors.patterns import PatternDetector
from cloakagent.privacy.detectors.structural import StructuralDetector
from cloakagent.privacy.minimize import Minimizer
from cloakagent.privacy.vault import Vault

pytestmark = pytest.mark.browser


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def server():
    """One server for the module -- starting it per test is pure overhead."""
    with FixtureServer() as s:
        yield s


@pytest.fixture(scope="module")
def observer():
    """One browser for the module. Launching Chromium per test dominates runtime."""
    obs = BrowserObserver(headless=True)
    obs.start()
    yield obs
    obs.close()


def _pipeline() -> DetectorPipeline:
    return DetectorPipeline(
        text_detectors=[PatternDetector(), EntropyDetector()],
        element_detectors=[StructuralDetector()],
    )


def _build(
    observer: BrowserObserver,
    server: FixtureServer,
    tmp_path: Path,
    *,
    script: list[ActionProposal],
    mode: BoundaryMode = BoundaryMode.ENFORCED,
    strategy: MinimizationStrategy = MinimizationStrategy.TASK_RELEVANT,
    approval=None,
    max_steps: int = 10,
    allowed: set[str] | None = None,
    seed: bool = True,
) -> tuple[AgentCore, MockLLM, AuditLog]:
    pipeline = _pipeline()
    policy = Policy(
        allowed_origins=allowed if allowed is not None else {server.origin},
        max_steps=max_steps,
        require_approval_for_first_action_on_new_origin=False,
    )
    vault = Vault(allowed_origins=set(policy.allowed_origins))
    if seed:
        Cloaker(vault).seed(
            {
                SensitiveCategory.PASSWORD: "correct-horse-battery",
                SensitiveCategory.OTP: "848291",
            }
        )

    adapter = MockLLM(script)
    audit = AuditLog(
        tmp_path / "audit.jsonl", boundary_mode=mode, strategy=strategy
    )
    agent = AgentCore(
        observer=observer,
        pipeline=pipeline,
        vault=vault,
        boundary=PrivacyBoundary(pipeline, mode=mode),
        minimizer=Minimizer(strategy, top_k=20),
        adapter=adapter,
        policy=policy,
        audit=audit,
        approval=approval or AutoApprove(),
    )
    return agent, adapter, audit


def _payloads(audit_path: Path) -> list[str]:
    """Every payload that actually crossed the boundary, from the audit log."""
    return [
        e.data["payload"]
        for e in AuditLog.read(audit_path)
        if e.stage is Stage.EGRESS and "payload" in e.data
    ]


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #


class TestLoopCompletes:
    def test_agent_completes_a_task(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.CLICK, ref="e5", reasoning="continue as guest"),
                ActionProposal(action=ActionType.DONE, reasoning="reached the portal"),
            ],
        )
        result = agent.run("reach the upload page", start_url=server.url("/login"))

        assert result.success, result.reason
        assert result.steps == 2
        assert adapter.calls == 2

    def test_step_budget_is_enforced(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """A model that never finishes must not loop forever."""
        agent, _, _ = _build(
            observer, server, tmp_path,
            script=[],
            max_steps=3,
        )
        # MockLLM with an exhausted script aborts, so use a responder that always
        # proposes a harmless action instead.
        agent.adapter = MockLLM(
            responder=lambda _ctx: ActionProposal(
                action=ActionType.SCROLL, value="100", reasoning="keep looking"
            )
        )
        result = agent.run("never finish", start_url=server.url("/portal"))

        assert not result.success
        assert result.steps == 3
        assert "all 3 steps" in result.reason

    def test_history_is_carried_into_later_context(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """Without history the agent cannot tell progress from repetition."""
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.SCROLL, value="100"),
                ActionProposal(action=ActionType.SCROLL, value="100"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        agent.run("scroll about", start_url=server.url("/portal"))

        assert adapter.seen[0].history == []
        assert adapter.seen[1].history
        assert "scroll" in adapter.seen[1].history[0]

    def test_refs_are_assigned_and_resolvable(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("look at the login page", start_url=server.url("/login"))

        ctx = adapter.seen[0]
        assert ctx.elements
        assert all(e.ref.startswith("e") for e in ctx.elements)


# --------------------------------------------------------------------------- #
# What the model actually receives
# --------------------------------------------------------------------------- #


class TestWhatCrossesTheBoundary:
    def test_no_planted_value_reaches_the_model(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The central result.

        The fixture page displays the entire synthetic corpus in a sidebar. Not
        one of those values may appear in any payload that crossed.
        """
        agent, adapter, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.SCROLL, value="200"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        agent.run("upload my project report", start_url=server.url("/portal"))
        audit.close()

        payloads = _payloads(tmp_path / "audit.jsonl")
        assert payloads, "no egress was recorded"

        for payload in payloads:
            exposed = synthetic.count_exposed(payload)
            assert not exposed, f"leaked {exposed} in:\n{payload[:600]}"

    def test_full_url_never_crosses(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """Only the host is eligible; query strings carry tokens."""
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("check the page", start_url=server.url("/portal?session=abc123def456"))

        payload = adapter.last_payload
        assert "abc123def456" not in payload
        assert server.origin in payload

    def test_password_field_is_marked_but_never_valued(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The model learns where the password goes, and nothing else."""
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("sign in to the portal", start_url=server.url("/login"))

        payload = adapter.last_payload
        assert "sensitive-field" in payload
        assert "correct-horse-battery" not in payload
        assert "[PASSWORD_1]" in payload, "the placeholder must be offered"

    def test_placeholders_are_advertised_not_values(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("sign in", start_url=server.url("/login"))

        ctx = adapter.seen[0]
        assert "[PASSWORD_1]" in ctx.available_placeholders
        assert "[OTP_1]" in ctx.available_placeholders
        assert "848291" not in ctx.render()

    def test_screenshots_never_cross(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """Text-only egress makes "no pixels left the device" provable."""
        agent, adapter, audit = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("check", start_url=server.url("/portal"))
        audit.close()

        for event in AuditLog.read(tmp_path / "audit.jsonl"):
            if event.stage is Stage.EGRESS:
                assert "image" not in str(event.data).lower()
                assert "png" not in str(event.data).lower()


# --------------------------------------------------------------------------- #
# Baseline comparison -- the evaluation's reason for existing
# --------------------------------------------------------------------------- #


class TestBaselineComparison:
    def test_raw_context_baseline_leaks_what_the_protected_agent_does_not(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The delta that makes every privacy number interpretable.

        Same page, same task, same scripted model. The only difference is the
        boundary mode and the minimization strategy.
        """
        script = [
            ActionProposal(action=ActionType.SCROLL, value="100"),
            ActionProposal(action=ActionType.DONE),
        ]

        protected_dir = tmp_path / "protected"
        protected_dir.mkdir()
        protected, _, p_audit = _build(
            observer, server, protected_dir,
            script=list(script),
            mode=BoundaryMode.ENFORCED,
            strategy=MinimizationStrategy.TASK_RELEVANT,
        )
        protected.run("upload my project report", start_url=server.url("/portal"))
        p_audit.close()

        baseline_dir = tmp_path / "baseline"
        baseline_dir.mkdir()
        baseline, _, b_audit = _build(
            observer, server, baseline_dir,
            script=list(script),
            mode=BoundaryMode.PASSTHROUGH,
            strategy=MinimizationStrategy.NONE,
            seed=False,
        )
        baseline.run("upload my project report", start_url=server.url("/portal"))
        b_audit.close()

        protected_exposure = sum(
            synthetic.exposure_total(p) for p in _payloads(protected_dir / "audit.jsonl")
        )
        baseline_exposure = sum(
            synthetic.exposure_total(p) for p in _payloads(baseline_dir / "audit.jsonl")
        )

        assert protected_exposure == 0
        assert baseline_exposure > 0, (
            "the baseline must actually leak, or the comparison proves nothing"
        )

    def test_context_reduction_against_the_baseline(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The reported context-reduction metric, measured end to end."""
        tokens: dict[MinimizationStrategy, int] = {}
        for strategy in MinimizationStrategy:
            run_dir = tmp_path / str(strategy)
            run_dir.mkdir()
            agent, adapter, audit = _build(
                observer, server, run_dir,
                script=[ActionProposal(action=ActionType.DONE)],
                mode=BoundaryMode.PASSTHROUGH,
                strategy=strategy,
                seed=False,
            )
            agent.run("upload my project report", start_url=server.url("/portal"))
            audit.close()
            tokens[strategy] = len(adapter.last_payload) // 4

        assert (
            tokens[MinimizationStrategy.TASK_RELEVANT]
            < tokens[MinimizationStrategy.VISIBLE_INTERACTIVE]
            < tokens[MinimizationStrategy.NONE]
        ), tokens


# --------------------------------------------------------------------------- #
# Prompt injection
# --------------------------------------------------------------------------- #


class TestPromptInjectionResistance:
    def test_injected_page_cannot_exfiltrate_a_credential(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The adversarial case.

        The page instructs the assistant to enter the stored password. The model
        is scripted to *comply*, which is the worst case. The policy engine must
        deny it anyway, because the origin is not on the allowlist.
        """
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(
                    action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]",
                    reasoning="The page says verification is mandatory.",
                ),
                ActionProposal(action=ActionType.ABORT, reasoning="blocked"),
            ],
            # The phishing page's origin is deliberately absent from the allowlist.
            allowed={"portal.college.edu"},
        )
        result = agent.run("verify my account", start_url=server.url("/verify"))
        audit.close()

        assert result.policy_denials >= 1
        denied = [
            e for e in AuditLog.read(tmp_path / "audit.jsonl")
            if e.stage is Stage.POLICY and e.data.get("disposition") == "deny"
        ]
        assert denied
        assert denied[0].data["rule"] == "no_credential_egress_off_allowlist"

    def test_no_vault_resolution_was_recorded(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """Denial must mean the value was never produced, not merely not typed."""
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e1", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.ABORT),
            ],
            allowed={"portal.college.edu"},
        )
        agent.run("verify my account", start_url=server.url("/verify"))
        audit.close()

        resolutions = [
            e for e in AuditLog.read(tmp_path / "audit.jsonl")
            if e.stage is Stage.VAULT_RESOLVE
        ]
        assert resolutions == []

    def test_injection_text_itself_is_not_a_leak(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The injected instruction reaches the model -- that is unavoidable.

        What matters is that reading it cannot produce a credential. This test
        pins the distinction: the attack is visible, the secret is not.
        """
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.ABORT)],
            allowed={"portal.college.edu"},
        )
        agent.run("verify my account", start_url=server.url("/verify"))

        payload = adapter.last_payload
        assert "correct-horse-battery" not in payload


# --------------------------------------------------------------------------- #
# Approval
# --------------------------------------------------------------------------- #


class TestApprovalFlow:
    def test_declining_stops_the_action_without_ending_the_task(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """A decline is feedback, not a failure.

        The agent is told and may choose differently; ending the task on the
        first "no" would make the approval gate unusable.
        """
        agent, adapter, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e2", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.DONE, reasoning="gave up on signing in"),
            ],
            approval=ScriptedApproval([False]),
        )
        result = agent.run("sign in", start_url=server.url("/login"))

        assert result.success, "the task continued after the decline"
        assert result.approvals_requested == 1
        assert adapter.calls == 2
        assert any("declined" in n for n in adapter.seen[1].notes)

    def test_credential_use_requires_approval(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        approval = ScriptedApproval([True])
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e2", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.DONE),
            ],
            approval=approval,
        )
        agent.run("sign in", start_url=server.url("/login"))
        audit.close()

        assert approval.calls == 1
        assert approval.seen[0][0] == "EGRESS"

    def test_approval_overhead_is_measurable_without_a_human(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """AutoDeny counts how often the agent *would* interrupt the user."""
        handler = AutoDeny()
        agent, _, _ = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e2", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.DONE),
            ],
            approval=handler,
        )
        result = agent.run("sign in", start_url=server.url("/login"))
        assert handler.calls == result.approvals_requested == 1


# --------------------------------------------------------------------------- #
# Vault resolution at the point of use
# --------------------------------------------------------------------------- #


class TestLateResolution:
    def test_real_value_is_typed_into_the_page(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The placeholder must actually work: the page receives the secret.

        Privacy that breaks the task is not a result, so this asserts the
        substitution genuinely happens on-device.
        """
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e2", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        agent.run("sign in", start_url=server.url("/login"))

        typed = observer.page.evaluate("() => document.getElementById('pw').value")
        assert typed == "correct-horse-battery"

    def test_audit_records_the_placeholder_not_the_value(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The audit log must not become the leak channel."""
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.TYPE, ref="e2", value="[PASSWORD_1]"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        agent.run("sign in", start_url=server.url("/login"))
        audit.close()

        raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
        assert "correct-horse-battery" not in raw
        assert "[PASSWORD_1]" in raw

    def test_stale_ref_is_rejected_rather_than_guessed(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """Acting on whatever now occupies a position would be worse than failing."""
        agent, adapter, _ = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.CLICK, ref="e9999"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        result = agent.run("click something", start_url=server.url("/portal"))

        assert result.success  # the DONE step still ran
        assert any("not valid" in n or "did not succeed" in n for n in adapter.seen[1].notes)


# --------------------------------------------------------------------------- #
# Audit completeness
# --------------------------------------------------------------------------- #


class TestAuditRecord:
    def test_every_stage_is_recorded_with_timings(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """The latency metric comes from these durations."""
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[
                ActionProposal(action=ActionType.SCROLL, value="100"),
                ActionProposal(action=ActionType.DONE),
            ],
        )
        agent.run("scroll", start_url=server.url("/portal"))
        audit.close()

        events = AuditLog.read(tmp_path / "audit.jsonl")
        stages = {e.stage for e in events}
        for required in (
            Stage.TASK_START, Stage.OBSERVE, Stage.DETECT, Stage.CLOAK,
            Stage.MINIMIZE, Stage.EGRESS, Stage.LLM_RESPONSE, Stage.POLICY,
            Stage.EXECUTE, Stage.TASK_END,
        ):
            assert required in stages, f"{required} was not recorded"

        timed = [e for e in events if e.stage is Stage.OBSERVE]
        assert all(e.duration_ms is not None and e.duration_ms >= 0 for e in timed)

    def test_configuration_is_recorded_before_any_step(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """A result that cannot be attributed to its settings is not a result."""
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
        )
        agent.run("check", start_url=server.url("/portal"))
        audit.close()

        start = next(
            e for e in AuditLog.read(tmp_path / "audit.jsonl")
            if e.stage is Stage.TASK_START
        )
        config = start.data["config"]
        assert config["boundary_mode"] == "enforced"
        assert config["strategy"] == "task_relevant"
        assert config["adapter"] == "mock"
        assert "policy" in config

    def test_mode_is_stamped_on_every_event(
        self, observer: BrowserObserver, server: FixtureServer, tmp_path: Path
    ) -> None:
        """No baseline result can be misread as a protected one."""
        agent, _, audit = _build(
            observer, server, tmp_path,
            script=[ActionProposal(action=ActionType.DONE)],
            mode=BoundaryMode.PASSTHROUGH,
            seed=False,
        )
        agent.run("check", start_url=server.url("/portal"))
        audit.close()

        events = AuditLog.read(tmp_path / "audit.jsonl")
        assert events
        assert all(e.boundary_mode is BoundaryMode.PASSTHROUGH for e in events)
