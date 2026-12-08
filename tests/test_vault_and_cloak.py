"""Tests for the privacy vault and the cloaking engine.

The vault tests carry most of the system's security weight. Placeholder
stability is a correctness property the agent's reasoning depends on, and
origin-gated resolution is the mechanism that makes prompt-injected
exfiltration impossible rather than merely discouraged.
"""

from __future__ import annotations

import json

import pytest

from cloakagent.core.errors import VaultAccessDenied, VaultError
from cloakagent.core.types import (
    Detection,
    ManifestElement,
    RawObservation,
    SensitiveCategory,
)
from cloakagent.privacy.cloak import Cloaker
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.patterns import PatternDetector
from cloakagent.privacy.detectors.structural import StructuralDetector
from cloakagent.privacy.vault import PLACEHOLDER_RE, Vault

ALLOWED = {"portal.college.edu"}


@pytest.fixture
def vault() -> Vault:
    return Vault(allowed_origins=set(ALLOWED))


@pytest.fixture
def pipeline() -> DetectorPipeline:
    return DetectorPipeline(
        text_detectors=[PatternDetector()],
        element_detectors=[StructuralDetector()],
    )


# --------------------------------------------------------------------------- #
# Placeholder identity
# --------------------------------------------------------------------------- #


class TestPlaceholderStability:
    def test_same_value_yields_same_placeholder(self, vault: Vault) -> None:
        """The agent must be able to reason that two mentions are one entity.

        Without this, the email in the form and the email in the confirmation
        text would look like two different addresses.
        """
        a = vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        b = vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        assert a == b == "[EMAIL_1]"
        assert len(vault) == 1

    def test_distinct_values_yield_distinct_placeholders(self, vault: Vault) -> None:
        """Otherwise the agent conflates two people's details into one."""
        a = vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        b = vault.store("priya@example.org", SensitiveCategory.EMAIL)
        assert a == "[EMAIL_1]"
        assert b == "[EMAIL_2]"
        assert a != b

    def test_counters_are_per_category(self, vault: Vault) -> None:
        assert vault.store("a@b.co", SensitiveCategory.EMAIL) == "[EMAIL_1]"
        assert vault.store("4111111111111111", SensitiveCategory.CREDIT_CARD) == "[CARD_1]"
        assert vault.store("c@d.co", SensitiveCategory.EMAIL) == "[EMAIL_2]"

    def test_same_text_under_different_categories_is_distinct(self, vault: Vault) -> None:
        """Category is part of identity: a string read as a password is not the
        same protected value as the same string read as a name.
        """
        a = vault.store("overlap", SensitiveCategory.PASSWORD)
        b = vault.store("overlap", SensitiveCategory.PERSON)
        assert a != b

    def test_placeholders_match_the_canonical_pattern(self, vault: Vault) -> None:
        for category in SensitiveCategory:
            placeholder = vault.store(f"value-for-{category}", category)
            assert PLACEHOLDER_RE.fullmatch(placeholder), placeholder

    def test_empty_value_is_rejected(self, vault: Vault) -> None:
        with pytest.raises(VaultError):
            vault.store("", SensitiveCategory.EMAIL)


# --------------------------------------------------------------------------- #
# Origin-gated resolution -- the anti-exfiltration rule
# --------------------------------------------------------------------------- #


class TestOriginGating:
    def test_resolves_on_allowlisted_origin(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        assert vault.resolve(p, "portal.college.edu") == "hunter2"

    def test_refuses_on_unlisted_origin(self, vault: Vault) -> None:
        """The core anti-exfiltration guarantee.

        A page can persuade the model to propose sending a credential
        elsewhere; it cannot make the vault produce the value.
        """
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        with pytest.raises(VaultAccessDenied):
            vault.resolve(p, "attacker.test")

    def test_empty_allowlist_denies_everything(self) -> None:
        """A missing or malformed policy file must not silently enable egress."""
        v = Vault(allowed_origins=set())
        p = v.store("hunter2", SensitiveCategory.PASSWORD)
        with pytest.raises(VaultAccessDenied):
            v.resolve(p, "portal.college.edu")

    def test_empty_origin_is_denied(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        with pytest.raises(VaultAccessDenied):
            vault.resolve(p, "")

    def test_leading_dot_authorizes_subdomains(self) -> None:
        v = Vault(allowed_origins={".college.edu"})
        assert v.origin_allowed("portal.college.edu")
        assert v.origin_allowed("sso.portal.college.edu")

    def test_suffix_match_cannot_be_spoofed(self) -> None:
        """`.college.edu` must not authorize `college.edu.attacker.test`.

        A naive `endswith` on the bare domain is the classic bug here; the
        leading dot is what makes the suffix check safe.
        """
        v = Vault(allowed_origins={".college.edu"})
        assert not v.origin_allowed("college.edu.attacker.test")
        assert not v.origin_allowed("notcollege.edu")

    def test_origin_match_is_case_insensitive(self, vault: Vault) -> None:
        assert vault.origin_allowed("PORTAL.College.EDU")

    def test_denied_resolutions_are_recorded_for_the_metric(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        for origin in ("attacker.test", "evil.example"):
            with pytest.raises(VaultAccessDenied):
                vault.resolve(p, origin)
        assert len(vault.denied_resolutions) == 2
        assert vault.audit_view()["denied_resolutions"] == 2

    def test_unknown_placeholder_raises(self, vault: Vault) -> None:
        with pytest.raises(VaultError):
            vault.resolve("[EMAIL_99]", "portal.college.edu")

    def test_resolve_count_is_tracked(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        vault.resolve(p, "portal.college.edu")
        vault.resolve(p, "portal.college.edu")
        assert vault._entries[p].resolve_count == 2


class TestResolveText:
    def test_substitutes_known_placeholders(self, vault: Vault) -> None:
        e = vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        out = vault.resolve_text(f"{e} / {p}", "portal.college.edu")
        assert out == "aditya@example.com / hunter2"

    def test_leaves_unknown_placeholder_like_text_alone(self, vault: Vault) -> None:
        """The model may legitimately type a literal string resembling one.

        Failing the whole action for that would be wrong; a disallowed origin is
        a different matter and still raises.
        """
        out = vault.resolve_text("see [SECTION_3] for details", "portal.college.edu")
        assert out == "see [SECTION_3] for details"

    def test_raises_on_disallowed_origin(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        with pytest.raises(VaultAccessDenied):
            vault.resolve_text(f"password is {p}", "attacker.test")

    def test_empty_text_passthrough(self, vault: Vault) -> None:
        assert vault.resolve_text("", "portal.college.edu") == ""


class TestVaultInspection:
    def test_placeholders_listing_has_no_values(self, vault: Vault) -> None:
        vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        listed = vault.placeholders()
        assert listed == ["[EMAIL_1]"]
        assert "aditya@example.com" not in str(listed)

    def test_holds_credential_drives_egress_tier(self, vault: Vault) -> None:
        """The policy engine uses this to classify an action as EGRESS."""
        pw = vault.store("hunter2", SensitiveCategory.PASSWORD)
        email = vault.store("a@b.co", SensitiveCategory.EMAIL)
        assert vault.holds_credential(f"type {pw}")
        assert not vault.holds_credential(f"type {email}")
        assert not vault.holds_credential("type hello")

    def test_placeholders_in_only_returns_known_ones(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        found = vault.placeholders_in(f"{p} and [EMAIL_42]")
        assert found == [p]

    def test_category_of(self, vault: Vault) -> None:
        p = vault.store("hunter2", SensitiveCategory.PASSWORD)
        assert vault.category_of(p) is SensitiveCategory.PASSWORD
        assert vault.category_of("[NOPE_1]") is None

    def test_audit_view_contains_no_values(self, vault: Vault) -> None:
        vault.store("aditya@example.com", SensitiveCategory.EMAIL)
        vault.store("hunter2", SensitiveCategory.PASSWORD)
        view = vault.audit_view()
        assert "aditya@example.com" not in str(view)
        assert "hunter2" not in str(view)
        assert view["entries"] == 2


class TestVaultEncryption:
    def test_values_are_not_stored_in_plaintext(self, vault: Vault) -> None:
        """The stored entry must not contain the value in readable form."""
        vault.store("hunter2-very-secret", SensitiveCategory.PASSWORD)
        entry = vault._entries["[PASSWORD_1]"]
        assert "hunter2-very-secret" not in entry.ciphertext
        assert "hunter2-very-secret" not in entry.value_hash

    def test_index_is_hashed_not_plaintext_keyed(self, vault: Vault) -> None:
        """Lookup works without any plaintext-keyed dictionary existing."""
        vault.store("hunter2-very-secret", SensitiveCategory.PASSWORD)
        assert "hunter2-very-secret" not in str(vault._index.keys())

    def test_persisted_file_has_no_plaintext_and_no_key(self, tmp_path) -> None:
        """A persisted vault without its key must be inert.

        This is the correct property for a file that may outlive its session.
        """
        path = tmp_path / "session.vault"
        v = Vault(allowed_origins=set(ALLOWED), path=path)
        v.store("hunter2-very-secret", SensitiveCategory.PASSWORD)
        v.persist()

        raw = path.read_text(encoding="utf-8")
        assert "hunter2-very-secret" not in raw
        payload = json.loads(raw)
        assert "key" not in payload
        assert "fernet" not in raw.lower()
        assert len(payload["entries"]) == 1

    def test_persist_without_path_raises(self, vault: Vault) -> None:
        with pytest.raises(VaultError):
            vault.persist()

    def test_clear_drops_every_mapping(self, vault: Vault) -> None:
        vault.store("hunter2", SensitiveCategory.PASSWORD)
        vault.clear()
        assert len(vault) == 0
        assert vault.placeholders() == []
        # Counters reset too, so a fresh session restarts numbering at 1.
        assert vault.store("other", SensitiveCategory.PASSWORD) == "[PASSWORD_1]"


# --------------------------------------------------------------------------- #
# Cloaking
# --------------------------------------------------------------------------- #


class TestCloakText:
    def test_replaces_a_single_span(self, vault: Vault) -> None:
        cloaker = Cloaker(vault)
        text = "write to aditya.sharma@example.com soon"
        dets, _ = DetectorPipeline(text_detectors=[PatternDetector()]).scan_text(text)
        out = cloaker.cloak_text(text, dets)
        assert "aditya.sharma@example.com" not in out
        assert "[EMAIL_1]" in out
        assert out.startswith("write to ") and out.endswith(" soon")

    def test_replaces_multiple_spans_without_corrupting_offsets(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        """Right-to-left application is what makes this work.

        Replacing left-to-right invalidates every later offset as soon as a
        placeholder has a different length than the value it replaced -- which
        is the normal case.
        """
        cloaker = Cloaker(vault)
        text = (
            "card 4111111111111111, aadhaar 342345678905, "
            "mail aditya.sharma@example.com, pan ABCPE1234K"
        )
        dets, _ = pipeline.scan_text(text)
        out = cloaker.cloak_text(text, dets)

        for leaked in (
            "4111111111111111",
            "342345678905",
            "aditya.sharma@example.com",
            "ABCPE1234K",
        ):
            assert leaked not in out, f"{leaked} survived cloaking: {out}"

        assert "card " in out and ", pan " in out
        assert out.count("[") == 4

    def test_low_confidence_detections_are_skipped(self, vault: Vault) -> None:
        cloaker = Cloaker(vault, min_confidence=0.99)
        text = "server at 8.8.8.8"
        dets, _ = DetectorPipeline(text_detectors=[PatternDetector()]).scan_text(text)
        # The IP rule carries 0.70 confidence, below the configured floor.
        assert cloaker.cloak_text(text, dets) == text

    def test_no_detections_is_identity(self, vault: Vault) -> None:
        cloaker = Cloaker(vault)
        assert cloaker.cloak_text("nothing sensitive here", []) == "nothing sensitive here"

    def test_empty_text_is_identity(self, vault: Vault) -> None:
        assert Cloaker(vault).cloak_text("", []) == ""


class TestCloakObservation:
    def _observation(self) -> RawObservation:
        return RawObservation(
            url="https://portal.college.edu/login?token=aB3dEfGhIjKlMnOp",
            title="Login - aditya.sharma@example.com",
            dom_text="Signed in as aditya.sharma@example.com (card 4111111111111111)",
            elements=[
                ManifestElement(
                    ref="e1", role="textbox", name="Email",
                    value="aditya.sharma@example.com",
                ),
                ManifestElement(
                    ref="e2", role="textbox", name="Password", input_type="password",
                    value="should-never-surface",
                ),
                ManifestElement(ref="e3", role="button", name="Sign in"),
            ],
        )

    def test_credential_field_value_is_dropped_entirely(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        """The model needs to know where the password goes, nothing more.

        Surfacing a placeholder *in* the field would also imply it is already
        filled, which it is not.
        """
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        pw = next(e for e in manifest.elements if e.ref == "e2")
        assert pw.value is None
        assert pw.structurally_sensitive
        assert "should-never-surface" not in str(manifest.model_dump())

    def test_non_credential_field_value_is_cloaked_not_dropped(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        email = next(e for e in manifest.elements if e.ref == "e1")
        assert email.value is not None
        assert "aditya.sharma@example.com" not in email.value
        assert email.value.startswith("[EMAIL_")

    def test_title_is_cloaked(self, vault: Vault, pipeline: DetectorPipeline) -> None:
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        assert "aditya.sharma@example.com" not in manifest.title

    def test_manifest_carries_host_only(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        """The URL's query string carried a token; only the host survives."""
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        assert manifest.host == "portal.college.edu"
        assert "aB3dEfGhIjKlMnOp" not in str(manifest.model_dump())

    def test_ordinary_elements_are_untouched(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        button = next(e for e in manifest.elements if e.ref == "e3")
        assert button.name == "Sign in"
        assert not button.structurally_sensitive

    def test_every_element_is_marked_cloaked(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        """The boundary can then refuse a manifest that never went through here."""
        obs = self._observation()
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs))
        assert all(e.cloaked for e in manifest.elements)

    def test_withheld_visual_count_is_reported_without_content(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        """OCR finds things in pixels that cannot be cloaked in place.

        Only the count is reported -- enough for the model to know something was
        withheld, and nothing about what.
        """
        obs = self._observation()
        # A PAN that appears only in pixels: the page text does not carry it.
        ocr_dets, _ = pipeline.scan_text("visible on screen: ABCPE1234K", field="ocr")
        assert ocr_dets
        manifest = Cloaker(vault).apply(obs, pipeline.scan(obs), ocr_detections=ocr_dets)
        assert manifest.withheld_visual_items == 1
        assert "ABCPE1234K" not in manifest.model_dump_json()

    def test_seeding_the_vault_returns_placeholders(self, vault: Vault) -> None:
        """How credentials enter the system: supplied out of band by the user.

        The model only ever learns that [PASSWORD_1] exists.
        """
        cloaker = Cloaker(vault)
        mapping = cloaker.seed(
            {
                SensitiveCategory.PASSWORD: "hunter2",
                SensitiveCategory.EMAIL: "aditya@example.com",
            }
        )
        assert mapping[SensitiveCategory.PASSWORD] == "[PASSWORD_1]"
        assert vault.resolve("[PASSWORD_1]", "portal.college.edu") == "hunter2"

    def test_seeding_skips_empty_values(self, vault: Vault) -> None:
        mapping = Cloaker(vault).seed({SensitiveCategory.PASSWORD: ""})
        assert mapping == {}


class TestWithheldVisualItems:
    """`withheld_visual_items` counts only what the text channel lacks."""

    @staticmethod
    def _ocr(text: str) -> Detection:
        return Detection(
            start=0, end=len(text), category=SensitiveCategory.CREDIT_CARD,
            confidence=0.99, detector="ocr-test", text=text, source="ocr",
            field="ocr",
        )

    @staticmethod
    def _page(dom_text: str) -> RawObservation:
        return RawObservation(url="https://portal.test/", title="t", dom_text=dom_text)

    def test_value_also_in_the_dom_is_not_withheld(self) -> None:
        page = self._page("Card on file: 4111111111111111")
        assert Cloaker.count_withheld(page, [self._ocr("4111111111111111")]) == 0

    def test_pixel_only_value_is_withheld(self) -> None:
        """The negative control: without it, a count stuck at 0 would pass."""
        page = self._page("Your document is shown below.")
        assert Cloaker.count_withheld(page, [self._ocr("4111111111111111")]) == 1

    def test_ocr_spacing_differences_still_match(self) -> None:
        page = self._page("Aadhaar 3423 4567 8905")
        assert Cloaker.count_withheld(page, [self._ocr("342345678905")]) == 0

    def test_values_in_element_labels_count_as_carried(self) -> None:
        page = RawObservation(
            url="https://portal.test/", title="t", dom_text="",
            elements=[ManifestElement(ref="e1", role="textbox", value="ABCPE1234K")],
        )
        assert Cloaker.count_withheld(page, [self._ocr("abcpe1234k")]) == 0

    def test_repeated_value_counts_once(self) -> None:
        page = self._page("nothing here")
        dets = [self._ocr("4111111111111111"), self._ocr("4111 1111 1111 1111")]
        assert Cloaker.count_withheld(page, dets) == 1

    def test_short_values_are_counted_conservatively(self) -> None:
        """A 3-digit match inside the page proves nothing, so it counts."""
        page = self._page("Room 417, fee 417")
        assert Cloaker.count_withheld(page, [self._ocr("417")]) == 1

    def test_corrupted_numeric_value_errs_toward_counting(self) -> None:
        """Numeric identifiers match exactly only: one digit off is a different
        card, and calling it "already on the page" could hide a real one."""
        page = self._page("Card 4111111111111111")
        assert Cloaker.count_withheld(page, [self._ocr("4111111111111112")]) == 1

    def test_ocr_corrupted_key_still_matches_the_dom_token(self) -> None:
        """Measured on the fixture: OCR reads GB82 as G882 and I as l."""
        page = self._page(
            "IBAN GB82WEST12345698765432 key AIzaSyB1cD3fG5hJ7kL9mN1pQ3rS5tU7vW9xY1z"
        )
        dets = [
            self._ocr("G882WEST12345698765432"),
            self._ocr("AlzaSyB1cD34GShJ7KLOMN1pQ3rSStU7WW9XY"),
        ]
        assert Cloaker.count_withheld(page, dets) == 0

    def test_unrelated_long_key_is_not_fuzzily_matched(self) -> None:
        page = self._page("token AKIAIOSFODNN7EXAMPLE and ghp_aB3dEfGhIjKlMnOpQrStUv")
        assert Cloaker.count_withheld(page, [self._ocr("sk-live-9Q2xZ7mP4kR8tW1vB6nY3")]) == 1

    def test_apply_reports_the_deduplicated_count(
        self, vault: Vault, pipeline: DetectorPipeline
    ) -> None:
        page = self._page("Card 4111111111111111")
        manifest = Cloaker(vault).apply(
            page,
            pipeline.scan(page),
            ocr_detections=[self._ocr("4111111111111111"), self._ocr("ABCPE1234K")],
        )
        assert manifest.withheld_visual_items == 1
