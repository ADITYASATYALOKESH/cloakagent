"""Tests for the five detection layers.

Detection quality is a reported metric, so these tests assert both halves of it:
recall over the planted corpus, and precision against bait shaped like sensitive
data but benign. A detector that passes only the positive cases is useless --
false positives fill the manifest with placeholders the agent cannot reason about
and make the context-reduction number meaningless.
"""

from __future__ import annotations

import pytest

from cloakagent.core.types import (
    Detection,
    ManifestElement,
    RawObservation,
    SensitiveCategory,
)
from cloakagent.eval import synthetic
from cloakagent.privacy.detectors import validators as v
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.entropy import (
    EntropyDetector,
    character_classes,
    shannon_entropy,
)
from cloakagent.privacy.detectors.patterns import PatternDetector
from cloakagent.privacy.detectors.structural import StructuralDetector

# --------------------------------------------------------------------------- #
# Layer 2 validators
# --------------------------------------------------------------------------- #


class TestLuhn:
    @pytest.mark.parametrize(
        "number", ["4111111111111111", "5500005555555559", "4111 1111 1111 1111"]
    )
    def test_accepts_valid(self, number: str) -> None:
        assert v.luhn(number)

    @pytest.mark.parametrize("number", ["4111111111111112", "1234567890123456"])
    def test_rejects_bad_checksum(self, number: str) -> None:
        assert not v.luhn(number)

    @pytest.mark.parametrize("number", ["411111111111", "41111111111111111111"])
    def test_rejects_wrong_length(self, number: str) -> None:
        assert not v.luhn(number)


class TestVerhoeffAadhaar:
    @pytest.mark.parametrize("number", ["342345678905", "562345678901", "349876543216"])
    def test_accepts_valid(self, number: str) -> None:
        assert v.is_aadhaar(number)

    def test_accepts_spaced_form(self) -> None:
        assert v.is_aadhaar("3423 4567 8905")

    def test_rejects_bad_checksum(self) -> None:
        assert not v.is_aadhaar("234567890123")

    @pytest.mark.parametrize("number", ["042345678905", "142345678905"])
    def test_rejects_leading_zero_or_one(self, number: str) -> None:
        """UIDAI issues no number starting 0 or 1.

        This cheaply rejects a large class of ordinary 12-digit figures --
        timestamps, order references -- before the checksum is even consulted.
        """
        assert not v.is_aadhaar(number)

    def test_rejects_repeated_digits(self) -> None:
        assert not v.is_aadhaar("999999999999")

    def test_rejects_wrong_length(self) -> None:
        assert not v.is_aadhaar("34234567890")


class TestPan:
    def test_accepts_valid_holder_type(self) -> None:
        assert v.is_pan("ABCPE1234K")

    def test_rejects_invalid_holder_type(self) -> None:
        """The 4th character encodes holder type; only certain letters issue.

        This is the constraint that makes PAN detection usable -- without it any
        five-letter/four-digit/letter run matches.
        """
        assert not v.is_pan("ABCDE1234K")

    def test_is_case_insensitive(self) -> None:
        assert v.is_pan("abcpe1234k")

    @pytest.mark.parametrize("bad", ["ABCPE1234", "ABCPE12345K", "ABCP1234K"])
    def test_rejects_malformed(self, bad: str) -> None:
        assert not v.is_pan(bad)


class TestIban:
    def test_accepts_valid(self) -> None:
        assert v.is_iban("GB82WEST12345698765432")

    def test_accepts_spaced_form(self) -> None:
        assert v.is_iban("GB82 WEST 1234 5698 7654 32")

    def test_rejects_bad_checksum(self) -> None:
        assert not v.is_iban("GB82WEST12345698765433")

    def test_rejects_wrong_length_for_country(self) -> None:
        assert not v.is_iban("GB82WEST123456987654")


class TestJwt:
    def test_accepts_decodable_header(self) -> None:
        jwt = next(k for k, c in synthetic.SENSITIVE.items() if c is SensitiveCategory.JWT)
        assert v.is_jwt(jwt)

    def test_rejects_shape_without_decodable_header(self) -> None:
        """Three base64url runs occur in cache keys and asset fingerprints.

        Requiring a decodable JSON header carrying `alg` removes that class.
        """
        assert not v.is_jwt("abcdefghij.klmnopqrst.uvwxyz1234")

    def test_rejects_non_json_header(self) -> None:
        assert not v.is_jwt("eyJub3Rqc29u.payload.sig")


class TestOtherValidators:
    def test_public_ip_accepts_routable(self) -> None:
        assert v.is_public_ip("8.8.8.8")

    @pytest.mark.parametrize("addr", ["192.168.1.1", "127.0.0.1", "10.0.0.1", "::1"])
    def test_public_ip_rejects_private_and_loopback(self, addr: str) -> None:
        """These appear constantly in local development pages and identify nobody."""
        assert not v.is_public_ip(addr)

    @pytest.mark.parametrize("addr", ["203.0.113.42", "198.51.100.7", "192.0.2.1"])
    def test_public_ip_rejects_documentation_ranges(self, addr: str) -> None:
        """RFC 5737 documentation blocks are non-routable and identify nobody.

        Python's `ipaddress` reports these as private, which is the behavior this
        validator relies on -- worth pinning, since a corpus built from
        documentation addresses would silently never trigger IP detection.
        """
        assert not v.is_public_ip(addr)

    def test_ssn_rejects_unissued_ranges(self) -> None:
        assert v.is_ssn("123-45-6789")
        assert not v.is_ssn("666-45-6789")
        assert not v.is_ssn("900-45-6789")
        assert not v.is_ssn("123-00-6789")

    def test_email_requires_plausible_tld(self) -> None:
        assert v.is_email("aditya.sharma@example.com")
        assert not v.is_email("build@2026-01-15")
        assert not v.is_email("no-at-sign.example.com")
        assert not v.is_email("two@@example.com")


# --------------------------------------------------------------------------- #
# Layer 1: structural
# --------------------------------------------------------------------------- #


class TestStructuralDetector:
    @pytest.fixture
    def detector(self) -> StructuralDetector:
        return StructuralDetector()

    def test_password_input_type_without_reading_value(
        self, detector: StructuralDetector
    ) -> None:
        """A password field is identified by its type, not its contents.

        This is what lets the perception layer suppress the value before it is
        ever read into a string.
        """
        el = ManifestElement(ref="e1", role="textbox", name="", input_type="password")
        assert detector.classify(el) is SensitiveCategory.PASSWORD

    @pytest.mark.parametrize(
        ("autocomplete", "expected"),
        [
            ("current-password", SensitiveCategory.PASSWORD),
            ("one-time-code", SensitiveCategory.OTP),
            ("cc-number", SensitiveCategory.CREDIT_CARD),
            ("cc-csc", SensitiveCategory.CVV),
            ("street-address", SensitiveCategory.ADDRESS),
            ("bday", SensitiveCategory.DATE_OF_BIRTH),
        ],
    )
    def test_autocomplete_is_strongest_signal(
        self, detector: StructuralDetector, autocomplete: str, expected: SensitiveCategory
    ) -> None:
        el = ManifestElement(ref="e1", role="textbox", placeholder_text=autocomplete)
        assert detector.classify(el) is expected

    @pytest.mark.parametrize(
        ("label", "expected"),
        [
            ("Password", SensitiveCategory.PASSWORD),
            ("Aadhaar Number", SensitiveCategory.AADHAAR),
            ("PAN Card", SensitiveCategory.PAN),
            ("CVV", SensitiveCategory.CVV),
            ("Card Number", SensitiveCategory.CREDIT_CARD),
            ("API Key", SensitiveCategory.API_KEY),
            ("Date of Birth", SensitiveCategory.DATE_OF_BIRTH),
            ("One-Time Code", SensitiveCategory.OTP),
        ],
    )
    def test_label_fallback(
        self, detector: StructuralDetector, label: str, expected: SensitiveCategory
    ) -> None:
        """Real forms often omit `autocomplete`, so labels are a needed fallback."""
        el = ManifestElement(ref="e1", role="textbox", name=label)
        assert detector.classify(el) is expected

    def test_attribute_beats_label(self, detector: StructuralDetector) -> None:
        """Declared machine-readable intent outranks a guess at English."""
        el = ManifestElement(
            ref="e1", role="textbox", name="Email Address", input_type="password"
        )
        assert detector.classify(el) is SensitiveCategory.PASSWORD

    def test_ignores_ordinary_elements(self, detector: StructuralDetector) -> None:
        for el in [
            ManifestElement(ref="e1", role="button", name="Submit"),
            ManifestElement(ref="e2", role="link", name="Home"),
            ManifestElement(ref="e3", role="textbox", name="Search", input_type="text"),
            ManifestElement(ref="e4", role="textbox", name="Comments"),
        ]:
            assert detector.classify(el) is None

    def test_label_fallback_can_be_disabled(self) -> None:
        detector = StructuralDetector(use_label_fallback=False)
        el = ManifestElement(ref="e1", role="textbox", name="Password")
        assert detector.classify(el) is None

    def test_is_credential_input_for_value_suppression(self) -> None:
        assert StructuralDetector.is_credential_input("password", None)
        assert StructuralDetector.is_credential_input(None, "one-time-code")
        assert not StructuralDetector.is_credential_input("text", "email")
        assert not StructuralDetector.is_credential_input(None, None)


# --------------------------------------------------------------------------- #
# Layer 2: patterns
# --------------------------------------------------------------------------- #


class TestPatternDetector:
    @pytest.fixture
    def detector(self) -> PatternDetector:
        return PatternDetector()

    @pytest.mark.parametrize(
        ("value", "category"),
        [(k, c) for k, c in synthetic.text_detectable().items()],
    )
    def test_recall_over_planted_corpus(
        self, detector: PatternDetector, value: str, category: SensitiveCategory
    ) -> None:
        """Every planted text-detectable value must be found in context."""
        text = f"Account details: {value} -- please verify."
        found = detector.scan(text)
        categories = {d.category for d in found}
        assert category in categories, f"{value!r} not detected as {category}"

    @pytest.mark.parametrize("benign", synthetic.BENIGN)
    def test_precision_against_bait(self, detector: PatternDetector, benign: str) -> None:
        """Values shaped like secrets but benign must not be flagged.

        Each entry targets a specific layer's failure mode; see the BENIGN corpus.
        """
        found = detector.scan(f"Reference: {benign}")
        matched = [d for d in found if d.text.strip() == benign]
        assert not matched, f"false positive on {benign!r}: {[d.detector for d in matched]}"

    def test_span_offsets_point_at_the_match(self, detector: PatternDetector) -> None:
        text = "mail me at aditya.sharma@example.com today"
        found = [d for d in detector.scan(text) if d.category is SensitiveCategory.EMAIL]
        assert len(found) == 1
        d = found[0]
        assert text[d.start : d.end] == "aditya.sharma@example.com"

    def test_connection_string_cloaks_only_the_password(
        self, detector: PatternDetector
    ) -> None:
        """A DB password is identifiable only from the surrounding URI shape.

        The detection must cover the password alone -- cloaking the whole URI
        would destroy the host the agent may legitimately need.
        """
        text = "DATABASE_URL=postgres://appuser:s3cr3t-pw@db.internal:5432/main"
        found = [d for d in detector.scan(text) if d.category is SensitiveCategory.PASSWORD]
        assert len(found) == 1
        assert found[0].text == "s3cr3t-pw"

    def test_url_query_token_detected(self, detector: PatternDetector) -> None:
        """Reset links and session ids in query strings are a real leak vector."""
        text = "https://portal.test/reset?token=aB3dEfGhIjKlMnOp"
        found = [d for d in detector.scan(text) if d.category is SensitiveCategory.URL_TOKEN]
        assert len(found) == 1
        assert found[0].text == "aB3dEfGhIjKlMnOp"

    def test_private_key_block(self, detector: PatternDetector) -> None:
        text = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAxyz\n"
            "-----END RSA PRIVATE KEY-----"
        )
        found = [
            d for d in detector.scan(text) if d.category is SensitiveCategory.PRIVATE_KEY
        ]
        assert found

    def test_truncated_private_key_header_still_detected(
        self, detector: PatternDetector
    ) -> None:
        """A streaming or clipped page may show only the opening delimiter.

        That is already conclusive and must not be missed.
        """
        found = detector.scan("-----BEGIN PRIVATE KEY-----")
        assert any(d.category is SensitiveCategory.PRIVATE_KEY for d in found)

    def test_phone_detection_is_region_aware(self, detector: PatternDetector) -> None:
        found = detector.scan("call +91 98765 43210 after six")
        assert any(d.category is SensitiveCategory.PHONE for d in found)

    def test_order_reference_is_not_a_phone(self, detector: PatternDetector) -> None:
        found = detector.scan("Order 100200300400 shipped")
        assert not any(d.category is SensitiveCategory.PHONE for d in found)

    def test_empty_text(self, detector: PatternDetector) -> None:
        assert detector.scan("") == []


# --------------------------------------------------------------------------- #
# Layer 3: entropy
# --------------------------------------------------------------------------- #


class TestEntropy:
    def test_shannon_entropy_bounds(self) -> None:
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaaaaaa") == 0.0
        assert shannon_entropy("abcd") == pytest.approx(2.0)

    def test_character_classes(self) -> None:
        assert character_classes("abc") == 1
        assert character_classes("abc123") == 2
        assert character_classes("Abc123") == 3
        assert character_classes("Abc123!") == 4

    def test_flags_generated_looking_token(self) -> None:
        detector = EntropyDetector()
        found = detector.scan("session=f8Kd92MzQp1LxVn4Tb7Yr3Wc5Hs6Ja0")
        assert any(d.category is SensitiveCategory.SECRET for d in found)

    @pytest.mark.parametrize(
        "benign",
        [
            "administrator",
            "internationalization",
            "content_security_policy_report_only",
            "application/vnd.openxmlformats",
        ],
    )
    def test_does_not_flag_written_identifiers(self, benign: str) -> None:
        """snake_case and long words are written, not generated."""
        detector = EntropyDetector()
        assert not detector.scan(benign)

    def test_confidence_never_outranks_pattern_layer(self) -> None:
        """An entropy hit knows something looks random; a pattern hit knows what
        it found. Overlap resolution must prefer the latter.
        """
        detector = EntropyDetector()
        found = detector.scan("tok=f8Kd92MzQp1LxVn4Tb7Yr3Wc5Hs6Ja0")
        assert found
        assert all(d.confidence <= 0.85 for d in found)

    def test_config_is_reportable(self) -> None:
        """Thresholds are reported parameters, not hidden constants."""
        cfg = EntropyDetector().config()
        assert set(cfg) == {
            "min_length",
            "min_entropy",
            "min_character_classes",
            "require_digit",
        }


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #


class _ExplodingDetector:
    name = "exploding"

    def scan(self, text: str, source: str = "dom") -> list[Detection]:
        raise RuntimeError("detector blew up")


class TestDetectorPipeline:
    def test_merge_prefers_credential_over_higher_confidence_noncredential(self) -> None:
        """A password hit overlapping a name hit must win even at lower confidence.

        Misclassifying a secret as a name would cloak it under a category the
        policy engine does not guard as EGRESS.
        """
        password = Detection(
            start=0, end=10, category=SensitiveCategory.PASSWORD, confidence=0.6,
            detector="structural", text="x" * 10, field="f",
        )
        person = Detection(
            start=2, end=8, category=SensitiveCategory.PERSON, confidence=0.99,
            detector="ner", text="x" * 6, field="f",
        )
        merged = DetectorPipeline.merge([person, password])
        assert [d.category for d in merged] == [SensitiveCategory.PASSWORD]

    def test_merge_keeps_non_overlapping(self) -> None:
        a = Detection(
            start=0, end=5, category=SensitiveCategory.EMAIL, confidence=0.9,
            detector="p", text="aaaaa", field="f",
        )
        b = Detection(
            start=10, end=15, category=SensitiveCategory.PHONE, confidence=0.9,
            detector="p", text="bbbbb", field="f",
        )
        assert len(DetectorPipeline.merge([a, b])) == 2

    def test_merge_is_scoped_per_field(self) -> None:
        """Identical offsets in different texts are not an overlap.

        Without field scoping, a span at offset 0 of an element label would
        collide with a span at offset 0 of the page body and one would be lost.
        """
        a = Detection(
            start=0, end=5, category=SensitiveCategory.EMAIL, confidence=0.9,
            detector="p", text="aaaaa", field="el:e1:name",
        )
        b = Detection(
            start=0, end=5, category=SensitiveCategory.EMAIL, confidence=0.9,
            detector="p", text="bbbbb", field="dom_text",
        )
        assert len(DetectorPipeline.merge([a, b])) == 2

    def test_merge_returns_sorted_by_offset(self) -> None:
        late = Detection(
            start=20, end=25, category=SensitiveCategory.EMAIL, confidence=0.9,
            detector="p", text="x" * 5, field="f",
        )
        early = Detection(
            start=1, end=5, category=SensitiveCategory.PHONE, confidence=0.9,
            detector="p", text="x" * 4, field="f",
        )
        assert [d.start for d in DetectorPipeline.merge([late, early])] == [1, 20]

    def test_fails_closed_when_a_detector_raises(self) -> None:
        """A crashed detector must degrade usefulness, not privacy.

        The scanned text is marked sensitive in its entirety -- the wrong
        direction to fail would be to pass it through unexamined.
        """
        pipeline = DetectorPipeline(text_detectors=[_ExplodingDetector()], fail_closed=True)
        found, failed = pipeline.scan_text("some page text", field="dom_text")
        assert failed == ["exploding"]
        assert len(found) == 1
        assert found[0].category is SensitiveCategory.SECRET
        assert (found[0].start, found[0].end) == (0, len("some page text"))

    def test_fail_open_can_be_requested_explicitly(self) -> None:
        pipeline = DetectorPipeline(text_detectors=[_ExplodingDetector()], fail_closed=False)
        found, failed = pipeline.scan_text("some page text")
        assert failed == ["exploding"]
        assert found == []

    def test_pipeline_stamps_the_field_on_every_detection(self) -> None:
        """Detectors do not know which field they scan; the pipeline owns that."""
        pipeline = DetectorPipeline(text_detectors=[PatternDetector()])
        found, _ = pipeline.scan_text(
            "aditya.sharma@example.com", field="el:e7:value"
        )
        assert found
        assert all(d.field == "el:e7:value" for d in found)

    def test_scan_observation_groups_by_field(self) -> None:
        pipeline = DetectorPipeline(
            text_detectors=[PatternDetector()],
            element_detectors=[StructuralDetector()],
        )
        obs = RawObservation(
            url="https://portal.test/login",
            title="Login",
            dom_text="Contact aditya.sharma@example.com",
            elements=[
                ManifestElement(ref="e1", role="textbox", name="Password", input_type="password"),
                ManifestElement(
                    ref="e2", role="textbox", name="Email",
                    value="priya.menon@example.org",
                ),
            ],
        )
        result = pipeline.scan(obs)

        assert result.element_categories["e1"] is SensitiveCategory.PASSWORD
        grouped = result.by_field()
        assert "dom_text" in grouped
        assert "el:e2:value" in grouped
        for field, dets in grouped.items():
            assert all(d.field == field for d in dets)

    def test_scan_result_audit_view_has_no_values(self) -> None:
        pipeline = DetectorPipeline(text_detectors=[PatternDetector()])
        obs = RawObservation(
            url="https://x.test",
            title="",
            dom_text="card 4111111111111111",
        )
        view = pipeline.scan(obs).audit_view()
        assert "4111111111111111" not in str(view)
        assert view["by_category"]["CARD"] == 1
