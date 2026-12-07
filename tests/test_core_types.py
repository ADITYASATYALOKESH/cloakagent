"""Tests for the type-level privacy boundary.

These are the most important tests in the project. If `RawObservation` ever stops
being `NeverEgress`, or `SanitizedContext` ever starts being one, the central
guarantee has silently inverted and everything downstream is decoration.
"""

from __future__ import annotations

import pytest

from cloakagent.core.types import (
    ActionProposal,
    ActionType,
    CloakedManifest,
    Detection,
    Disposition,
    ManifestElement,
    MinimizationStrategy,
    NeverEgress,
    PolicyDecision,
    RawObservation,
    RiskTier,
    SanitizedContext,
    SensitiveCategory,
)


class TestEgressMarking:
    def test_raw_observation_is_never_egress(self) -> None:
        obs = RawObservation(url="https://x.test", title="t", dom_text="")
        assert isinstance(obs, NeverEgress)

    def test_detection_is_never_egress(self) -> None:
        d = Detection(
            start=0, end=5, category=SensitiveCategory.EMAIL, confidence=1.0,
            detector="t", text="a@b.c",
        )
        assert isinstance(d, NeverEgress)

    def test_cloaked_manifest_is_still_never_egress(self) -> None:
        """Cloaking alone does not make a manifest egress-eligible.

        It still holds every element on the page. Minimization has not run yet,
        so it must not be sendable.
        """
        m = CloakedManifest(host="x.test", title="t")
        assert isinstance(m, NeverEgress)

    def test_sanitized_context_is_not_never_egress(self) -> None:
        ctx = SanitizedContext(task="t", step=1, url_host="x.test", page_title="T")
        assert not isinstance(ctx, NeverEgress)


class TestRawObservationHost:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://portal.college.edu/upload?token=SECRET123", "portal.college.edu"),
            ("http://localhost:8000/a/b/c", "localhost:8000"),
            ("https://mail.example.com/#inbox/reset?k=abc", "mail.example.com"),
        ],
    )
    def test_host_discards_path_and_query(self, url: str, expected: str) -> None:
        """Query strings routinely carry session tokens and reset links.

        Only the host is ever eligible to cross the boundary.
        """
        obs = RawObservation(url=url, title="", dom_text="")
        assert obs.host == expected

    def test_host_never_contains_query_token(self) -> None:
        obs = RawObservation(
            url="https://x.test/p?session=abc123def456", title="", dom_text=""
        )
        assert "abc123def456" not in obs.host

    def test_scannable_texts_includes_element_names_and_values(self) -> None:
        obs = RawObservation(
            url="https://x.test",
            title="Title",
            dom_text="body text",
            elements=[ManifestElement(ref="e1", role="textbox", name="Email", value="a@b.c")],
        )
        blob = " ".join(t for _, _, t in obs.scannable_texts())
        assert "body text" in blob
        assert "Email" in blob
        assert "a@b.c" in blob

    def test_scannable_texts_fields_identify_their_own_string(self) -> None:
        """Each detection's offsets index into exactly one named text.

        Without distinct field names the cloaker cannot tell which string a span
        belongs to, and overlap resolution would discard spans that merely share
        an offset across different texts.
        """
        obs = RawObservation(
            url="https://x.test/p?token=abc",
            title="Title",
            dom_text="body",
            elements=[ManifestElement(ref="e4", role="textbox", name="Email", value="a@b.c")],
        )
        fields = {f for f, _, _ in obs.scannable_texts()}
        assert fields == {"dom_text", "title", "url", "el:e4:name", "el:e4:value"}

    def test_scannable_texts_includes_url_so_query_tokens_are_detected(self) -> None:
        """The URL is scanned even though only the host may be sent.

        Reset links and session tokens live in query strings, and a value found
        there still needs to be known to the vault and the policy engine.
        """
        obs = RawObservation(
            url="https://x.test/reset?token=s3cr3tvalue", title="", dom_text=""
        )
        urls = [t for f, _, t in obs.scannable_texts() if f == "url"]
        assert urls == ["https://x.test/reset?token=s3cr3tvalue"]

    def test_scannable_texts_drops_empty_strings(self) -> None:
        obs = RawObservation(url="https://x.test", title="", dom_text="")
        assert all(t for _, _, t in obs.scannable_texts())


class TestDetection:
    def test_audit_view_excludes_matched_text(self) -> None:
        """The audit log must not become a leak channel."""
        d = Detection(
            start=0, end=16, category=SensitiveCategory.PASSWORD, confidence=0.99,
            detector="structural", text="hunter2hunter2!!",
        )
        view = d.audit_view()
        assert "text" not in view
        assert "hunter2hunter2!!" not in str(view)
        assert view["category"] == "PASSWORD"
        assert view["length"] == 16

    def test_overlaps(self) -> None:
        def det(s: int, e: int) -> Detection:
            return Detection(
                start=s, end=e, category=SensitiveCategory.EMAIL,
                confidence=1.0, detector="t", text="x",
            )

        assert det(0, 10).overlaps(det(5, 15))
        assert not det(0, 10).overlaps(det(10, 20))
        assert not det(0, 5).overlaps(det(6, 9))

    def test_confidence_is_bounded(self) -> None:
        with pytest.raises(ValueError):
            Detection(
                start=0, end=1, category=SensitiveCategory.EMAIL, confidence=1.5,
                detector="t", text="x",
            )


class TestSensitiveCategory:
    @pytest.mark.parametrize(
        "cat",
        [
            SensitiveCategory.PASSWORD,
            SensitiveCategory.API_KEY,
            SensitiveCategory.JWT,
            SensitiveCategory.PRIVATE_KEY,
            SensitiveCategory.OTP,
            SensitiveCategory.CVV,
            SensitiveCategory.SECRET,
        ],
    )
    def test_credential_categories(self, cat: SensitiveCategory) -> None:
        assert cat.is_credential

    @pytest.mark.parametrize(
        "cat",
        [
            SensitiveCategory.EMAIL,
            SensitiveCategory.PERSON,
            SensitiveCategory.LOCATION,
            SensitiveCategory.CREDIT_CARD,
        ],
    )
    def test_non_credential_categories(self, cat: SensitiveCategory) -> None:
        assert not cat.is_credential

    def test_value_is_the_placeholder_stem(self) -> None:
        assert SensitiveCategory.CREDIT_CARD.value == "CARD"
        assert SensitiveCategory.ORGANIZATION.value == "ORG"


class TestManifestElement:
    def test_render_is_compact(self) -> None:
        el = ManifestElement(ref="e3", role="textbox", name="Email", value="[EMAIL_1]")
        assert el.render() == 'e3 textbox "Email" = [EMAIL_1]'

    def test_render_flags_sensitive_field(self) -> None:
        el = ManifestElement(
            ref="e9", role="textbox", name="Password",
            input_type="password", structurally_sensitive=True,
        )
        out = el.render()
        assert "(sensitive-field)" in out
        assert "<password>" in out

    def test_render_omits_default_text_input_type(self) -> None:
        """Noise reduction: 'text' is the common case and carries no signal."""
        el = ManifestElement(ref="e1", role="textbox", name="Name", input_type="text")
        assert "<text>" not in el.render()

    def test_is_immutable(self) -> None:
        el = ManifestElement(ref="e1", role="button")
        with pytest.raises(Exception):
            el.ref = "e2"  # type: ignore[misc]


class TestSanitizedContext:
    def test_render_contains_host_not_full_url(self) -> None:
        ctx = SanitizedContext(
            task="upload report", step=2, url_host="portal.test", page_title="Upload"
        )
        out = ctx.render()
        assert "portal.test" in out
        assert "https://" not in out

    def test_render_includes_elements_and_placeholders(self) -> None:
        ctx = SanitizedContext(
            task="log in",
            step=1,
            url_host="portal.test",
            page_title="Login",
            elements=[
                ManifestElement(ref="e1", role="textbox", name="Username"),
                ManifestElement(ref="e2", role="button", name="Sign in"),
            ],
            available_placeholders=["[EMAIL_1]", "[PASSWORD_1]"],
        )
        out = ctx.render()
        assert "e1 textbox" in out
        assert "e2 button" in out
        assert "[PASSWORD_1]" in out
        assert "substituted locally" in out

    def test_render_handles_empty_element_set(self) -> None:
        ctx = SanitizedContext(task="t", step=1, url_host="x.test", page_title="T")
        assert "ELEMENTS: (none available)" in ctx.render()

    def test_default_strategy_is_task_relevant(self) -> None:
        ctx = SanitizedContext(task="t", step=1, url_host="x.test", page_title="T")
        assert ctx.strategy is MinimizationStrategy.TASK_RELEVANT


class TestActionProposal:
    def test_describe_shows_placeholder_not_value(self) -> None:
        """An approval prompt must never display the secret being authorized."""
        p = ActionProposal(action=ActionType.TYPE, ref="e4", value="[PASSWORD_1]")
        assert "[PASSWORD_1]" in p.describe()

    def test_terminal_actions(self) -> None:
        assert ActionProposal(action=ActionType.DONE).is_terminal
        assert ActionProposal(action=ActionType.ABORT).is_terminal
        assert not ActionProposal(action=ActionType.CLICK, ref="e1").is_terminal


class TestPolicyDecision:
    def test_approval_required_is_still_permitted(self) -> None:
        """Requiring approval is not denial; the loop must not treat it as such."""
        d = PolicyDecision(
            disposition=Disposition.REQUIRE_APPROVAL, tier=RiskTier.SENSITIVE, reason="upload"
        )
        assert d.permitted

    def test_deny_is_not_permitted(self) -> None:
        d = PolicyDecision(
            disposition=Disposition.DENY, tier=RiskTier.DESTRUCTIVE, reason="payment"
        )
        assert not d.permitted
