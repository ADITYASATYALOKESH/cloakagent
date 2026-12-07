"""Tests for context minimization and the privacy boundary.

The boundary tests are the project's central claim expressed as assertions: raw
perception cannot cross, a leak fails closed, and the baseline passthrough mode
cannot be reached by accident.
"""

from __future__ import annotations

import pytest

from cloakagent.core.errors import BoundaryViolation, RawEgressAttempt
from cloakagent.core.types import (
    BoundaryMode,
    CloakedManifest,
    Detection,
    ManifestElement,
    MinimizationStrategy,
    RawObservation,
    SanitizedContext,
)
from cloakagent.eval import synthetic
from cloakagent.privacy.boundary import EgressRecord, PrivacyBoundary
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.entropy import EntropyDetector
from cloakagent.privacy.detectors.patterns import PatternDetector
from cloakagent.privacy.minimize import Minimizer
from cloakagent.privacy.vault import Vault


@pytest.fixture
def pipeline() -> DetectorPipeline:
    return DetectorPipeline(text_detectors=[PatternDetector(), EntropyDetector()])


def _manifest(n_noise: int = 40) -> CloakedManifest:
    """A page with a small relevant form buried in unrelated furniture."""
    elements = [
        ManifestElement(ref="e1", role="textbox", name="Search reports", cloaked=True),
        ManifestElement(ref="e2", role="button", name="Upload project report", cloaked=True),
        ManifestElement(
            ref="e3", role="textbox", name="Password", input_type="password",
            structurally_sensitive=True, cloaked=True,
        ),
        ManifestElement(ref="e4", role="link", name="Privacy policy", cloaked=True),
        ManifestElement(ref="e5", role="heading", name="Welcome", cloaked=True),
        ManifestElement(ref="e6", role="button", name="Hidden action", visible=False, cloaked=True),
        ManifestElement(
            ref="e7", role="button", name="Disabled action",
            enabled=False, cloaked=True,
        ),
    ]
    elements += [
        ManifestElement(ref=f"n{i}", role="link", name=f"Unrelated nav item {i}", cloaked=True)
        for i in range(n_noise)
    ]
    return CloakedManifest(host="portal.test", title="Reports", elements=elements)


# --------------------------------------------------------------------------- #
# Minimization
# --------------------------------------------------------------------------- #


class TestMinimizationStrategies:
    def test_none_keeps_everything(self) -> None:
        """The baseline a conventional agent would send."""
        m = Minimizer(MinimizationStrategy.NONE)
        manifest = _manifest()
        ctx = m.select(manifest, "upload my project report", 1)
        assert len(ctx.elements) == len(manifest.elements)

    def test_visible_interactive_drops_furniture(self) -> None:
        m = Minimizer(MinimizationStrategy.VISIBLE_INTERACTIVE)
        ctx = m.select(_manifest(), "upload my project report", 1)
        refs = {e.ref for e in ctx.elements}
        assert "e5" not in refs, "a heading is not actionable"
        assert "e6" not in refs, "an invisible element is not perceivable"
        assert "e7" not in refs, "a disabled element cannot be acted on"
        assert "e2" in refs

    def test_disabled_can_be_included_on_request(self) -> None:
        m = Minimizer(MinimizationStrategy.VISIBLE_INTERACTIVE, include_disabled=True)
        ctx = m.select(_manifest(), "upload", 1)
        assert "e7" in {e.ref for e in ctx.elements}

    def test_task_relevant_is_strictly_smaller(self) -> None:
        manifest = _manifest()
        task = "upload my project report"
        sizes = {
            s: len(Minimizer(s, top_k=10).select(manifest, task, 1).elements)
            for s in MinimizationStrategy
        }
        assert (
            sizes[MinimizationStrategy.TASK_RELEVANT]
            < sizes[MinimizationStrategy.VISIBLE_INTERACTIVE]
            < sizes[MinimizationStrategy.NONE]
        ), sizes

    def test_task_relevant_retains_the_task_relevant_element(self) -> None:
        m = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=5)
        ctx = m.select(_manifest(), "upload my project report", 1)
        assert "e2" in {e.ref for e in ctx.elements}

    def test_credential_fields_survive_ranking(self) -> None:
        """A password field shares no vocabulary with "upload my report".

        Dropping it would make a login step impossible for a reason the model
        cannot diagnose, so it is retained regardless of score.
        """
        m = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=3)
        ctx = m.select(_manifest(), "upload my project report", 1)
        assert "e3" in {e.ref for e in ctx.elements}

    def test_focused_element_survives_ranking(self) -> None:
        """The model must always be able to see where it currently is."""
        manifest = _manifest()
        focused = manifest.elements[-1].model_copy(update={"focused": True})
        manifest = manifest.model_copy(
            update={"elements": manifest.elements[:-1] + [focused]}
        )
        m = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=3)
        ctx = m.select(manifest, "upload my project report", 1)
        assert focused.ref in {e.ref for e in ctx.elements}

    def test_small_page_is_not_truncated(self) -> None:
        m = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=25)
        ctx = m.select(_manifest(n_noise=0), "upload", 1)
        assert len(ctx.elements) == 4  # the four actionable, visible, enabled ones

    def test_strategy_is_recorded_on_the_context(self) -> None:
        """Every result must be attributable to the configuration that produced it."""
        for s in MinimizationStrategy:
            ctx = Minimizer(s).select(_manifest(), "upload", 1)
            assert ctx.strategy is s

    def test_omission_is_disclosed_to_the_model(self) -> None:
        """The model must be able to say something necessary is missing.

        Silent omission would make minimization failures indistinguishable from
        the agent simply being wrong.
        """
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT, top_k=3).select(
            _manifest(), "upload my project report", 1
        )
        assert any("omitted" in n for n in ctx.notes)

    def test_withheld_visual_items_are_disclosed(self) -> None:
        manifest = _manifest(n_noise=0).model_copy(update={"withheld_visual_items": 3})
        ctx = Minimizer(MinimizationStrategy.NONE).select(manifest, "upload", 1)
        assert any("withheld" in n for n in ctx.notes)

    def test_history_and_host_are_carried_through(self) -> None:
        ctx = Minimizer().select(
            _manifest(), "upload", 3, history=["click e1", "type 'report'"]
        )
        assert ctx.history == ["click e1", "type 'report'"]
        assert ctx.url_host == "portal.test"
        assert ctx.step == 3


class TestContextReduction:
    def test_token_estimate_falls_with_each_strategy(self) -> None:
        """This ratio is the reported context-reduction metric."""
        manifest = _manifest()
        task = "upload my project report"
        tokens = {}
        for s in MinimizationStrategy:
            ctx = Minimizer(s, top_k=10).select(manifest, task, 1)
            tokens[s] = EgressRecord(ctx.render()).token_estimate

        baseline = tokens[MinimizationStrategy.NONE]
        reduction = 1 - tokens[MinimizationStrategy.TASK_RELEVANT] / baseline
        assert reduction > 0.5, f"expected material reduction, got {reduction:.0%}"


# --------------------------------------------------------------------------- #
# The airlock
# --------------------------------------------------------------------------- #


class TestTypeSeparation:
    def test_raw_observation_cannot_cross(self, pipeline: DetectorPipeline) -> None:
        """The central guarantee, checked at runtime as well as statically."""
        boundary = PrivacyBoundary(pipeline)
        raw = RawObservation(
            url="https://x.test", title="t", dom_text="card 4111111111111111"
        )
        with pytest.raises(RawEgressAttempt) as exc:
            boundary.send(raw)  # type: ignore[arg-type]
        assert "RawObservation" in str(exc.value)

    def test_cloaked_manifest_cannot_cross(self, pipeline: DetectorPipeline) -> None:
        """Cloaking alone does not make a manifest egress-eligible.

        Minimization has not run, so it still holds every element on the page.
        """
        boundary = PrivacyBoundary(pipeline)
        with pytest.raises(RawEgressAttempt):
            boundary.send(_manifest())  # type: ignore[arg-type]

    def test_arbitrary_objects_cannot_cross(self, pipeline: DetectorPipeline) -> None:
        """Catches duck-typed test doubles and **kwargs plumbing."""
        boundary = PrivacyBoundary(pipeline)
        for candidate in ["a bare string", {"dom": "text"}, 42, None]:
            with pytest.raises(RawEgressAttempt):
                boundary.send(candidate)  # type: ignore[arg-type]

    def test_sanitized_context_crosses(self, pipeline: DetectorPipeline) -> None:
        boundary = PrivacyBoundary(pipeline)
        ctx = SanitizedContext(
            task="upload the report", step=1, url_host="portal.test", page_title="Reports"
        )
        payload = boundary.send(ctx)
        assert "upload the report" in payload


class TestEgressRescan:
    def test_leak_raises_and_transmits_nothing(self, pipeline: DetectorPipeline) -> None:
        """A regression in the cloaker becomes a loud, counted failure.

        This is the re-scan's entire purpose: it is redundant on the happy path
        by design.
        """
        boundary = PrivacyBoundary(pipeline)
        leaky = SanitizedContext(
            task="pay the bill",
            step=1,
            url_host="portal.test",
            page_title="Checkout",
            elements=[
                ManifestElement(
                    ref="e1", role="textbox", name="Card",
                    value="4111111111111111", cloaked=True,
                )
            ],
        )
        with pytest.raises(BoundaryViolation) as exc:
            boundary.send(leaky)

        assert "CARD" in exc.value.categories
        assert boundary.violation_count == 1
        assert boundary.egress_count == 0, "nothing may be counted as transmitted"

    def test_violation_message_does_not_contain_the_value(
        self, pipeline: DetectorPipeline
    ) -> None:
        """The exception is logged and may appear in a traceback.

        It must not become the leak channel it exists to prevent.
        """
        boundary = PrivacyBoundary(pipeline)
        leaky = SanitizedContext(
            task="t", step=1, url_host="x.test", page_title="p",
            elements=[
                ManifestElement(
                    ref="e1", role="textbox", name="Card",
                    value="4111111111111111", cloaked=True,
                )
            ],
        )
        with pytest.raises(BoundaryViolation) as exc:
            boundary.send(leaky)
        assert "4111111111111111" not in str(exc.value)
        assert "4111111111111111" not in repr(exc.value.categories)

    def test_placeholders_do_not_trip_the_gate(self, pipeline: DetectorPipeline) -> None:
        """Without this the gate fights its own cloaker.

        Every successfully sanitized step would look like a violation.
        """
        vault = Vault(allowed_origins={"portal.test"})
        placeholders = [
            vault.store(value, category)
            for value, category in synthetic.text_detectable().items()
        ]
        boundary = PrivacyBoundary(pipeline)
        ctx = SanitizedContext(
            task="log in",
            step=1,
            url_host="portal.test",
            page_title="Login",
            elements=[
                ManifestElement(ref=f"e{i}", role="textbox", name="Field", value=p, cloaked=True)
                for i, p in enumerate(placeholders)
            ],
            available_placeholders=placeholders,
        )
        payload = boundary.send(ctx)
        assert boundary.violation_count == 0
        assert "[EMAIL_1]" in payload

    def test_a_clean_cloaked_context_passes(self, pipeline: DetectorPipeline) -> None:
        """End-to-end: plant values, cloak, minimize, and clear the gate."""
        from cloakagent.privacy.cloak import Cloaker
        from cloakagent.privacy.detectors.structural import StructuralDetector

        full = DetectorPipeline(
            text_detectors=[PatternDetector()],
            element_detectors=[StructuralDetector()],
        )
        vault = Vault(allowed_origins={"portal.test"})
        obs = RawObservation(
            url="https://portal.test/profile",
            title="Profile",
            dom_text=" | ".join(synthetic.text_detectable()),
            elements=[
                ManifestElement(ref="e1", role="textbox", name="Email",
                                value="aditya.sharma@example.com"),
                ManifestElement(ref="e2", role="button", name="Save"),
            ],
        )
        manifest = Cloaker(vault).apply(obs, full.scan(obs))
        ctx = Minimizer(MinimizationStrategy.TASK_RELEVANT).select(
            manifest, "update my profile email", 1
        )
        payload = PrivacyBoundary(full).send(ctx)

        assert synthetic.exposure_total(payload) == 0, synthetic.count_exposed(payload)

    def test_detector_failure_blocks_egress(self) -> None:
        """An unscanned payload is indistinguishable from an unsafe one."""

        class Exploding:
            name = "exploding"

            def scan(self, text: str, source: str = "dom") -> list[Detection]:
                raise RuntimeError("boom")

        boundary = PrivacyBoundary(DetectorPipeline(text_detectors=[Exploding()]))
        ctx = SanitizedContext(task="t", step=1, url_host="x.test", page_title="p")
        with pytest.raises(BoundaryViolation) as exc:
            boundary.send(ctx)
        assert any("detector-failed" in c for c in exc.value.categories)

    def test_allowed_categories_can_be_configured(self, pipeline: DetectorPipeline) -> None:
        """An explicit, recorded decision -- not a silent default."""
        boundary = PrivacyBoundary(pipeline, allow_categories={"IP"})
        ctx = SanitizedContext(
            task="t", step=1, url_host="x.test", page_title="host 8.8.8.8"
        )
        assert boundary.send(ctx)


class TestPassthroughBaseline:
    def test_enforced_is_the_default(self, pipeline: DetectorPipeline) -> None:
        assert PrivacyBoundary(pipeline).enforced

    def test_passthrough_must_be_requested_explicitly(
        self, pipeline: DetectorPipeline
    ) -> None:
        """Producing a baseline result requires asking for one."""
        boundary = PrivacyBoundary.passthrough(pipeline)
        assert not boundary.enforced
        assert boundary.mode is BoundaryMode.PASSTHROUGH

    def test_passthrough_does_not_sanitize(self, pipeline: DetectorPipeline) -> None:
        """The raw-context agent the evaluation compares against."""
        boundary = PrivacyBoundary.passthrough(pipeline)
        leaky = SanitizedContext(
            task="t", step=1, url_host="x.test", page_title="p",
            elements=[
                ManifestElement(ref="e1", role="textbox", name="Card",
                                value="4111111111111111")
            ],
        )
        payload = boundary.send(leaky)
        assert "4111111111111111" in payload
        assert boundary.violation_count == 0

    def test_mode_is_stamped_on_every_record(self, pipeline: DetectorPipeline) -> None:
        """No result can be misattributed to the protected configuration."""
        records: list[EgressRecord] = []
        boundary = PrivacyBoundary.passthrough(pipeline, on_egress=records.append)
        boundary.send(
            SanitizedContext(task="t", step=1, url_host="x.test", page_title="p")
        )
        assert records
        assert records[0].mode is BoundaryMode.PASSTHROUGH
        assert boundary.stats()["mode"] == "passthrough"


class TestEgressAccounting:
    def test_render_is_deterministic(self) -> None:
        """What is scanned must be exactly what is transmitted.

        The boundary scans `render()` and the adapter calls it again; the
        guarantee only holds if the function is pure.
        """
        ctx = SanitizedContext(
            task="upload", step=1, url_host="portal.test", page_title="Reports",
            elements=[ManifestElement(ref="e1", role="button", name="Upload")],
            available_placeholders=["[EMAIL_1]"],
            notes=["a note"],
            history=["click e2"],
        )
        assert ctx.render() == ctx.render()

    def test_records_token_estimate_and_count(self, pipeline: DetectorPipeline) -> None:
        records: list[EgressRecord] = []
        boundary = PrivacyBoundary(pipeline, on_egress=records.append)
        ctx = SanitizedContext(task="t", step=1, url_host="x.test", page_title="p")
        boundary.send(ctx)
        boundary.send(ctx)

        assert boundary.egress_count == 2
        assert len(records) == 2
        assert records[0].token_estimate > 0
        assert boundary.total_tokens_est == sum(r.token_estimate for r in records)

    def test_violations_are_reported_to_the_callback(
        self, pipeline: DetectorPipeline
    ) -> None:
        records: list[EgressRecord] = []
        boundary = PrivacyBoundary(pipeline, on_egress=records.append)
        leaky = SanitizedContext(
            task="t", step=1, url_host="x.test", page_title="card 4111111111111111"
        )
        with pytest.raises(BoundaryViolation):
            boundary.send(leaky)
        assert records and records[0].violations

    def test_audit_view_of_a_record_omits_the_payload(self) -> None:
        record = EgressRecord("TASK: secret-bearing payload")
        view = record.audit_view()
        assert "secret-bearing" not in str(view)
        assert view["chars"] == len("TASK: secret-bearing payload")
