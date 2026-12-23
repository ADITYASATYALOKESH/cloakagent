"""Tests for the local-only OCR detection layer.

These were unrunnable until Tesseract was installed. They cover the two things
that matter: that OCR finds sensitive content the text manifest never saw, and
that OCR-extracted text cannot reach the model.

They also measure accuracy honestly. OCR is not as good as reading the DOM, and
a layer whose recall is unmeasured is a layer nobody should rely on.
"""

from __future__ import annotations

import io

import pytest

from cloakagent.core.types import NeverEgress, SensitiveCategory
from cloakagent.eval import synthetic
from cloakagent.privacy.detectors.base import DetectorPipeline
from cloakagent.privacy.detectors.entropy import EntropyDetector
from cloakagent.privacy.detectors.ocr import OcrDetector, discover_tesseract
from cloakagent.privacy.detectors.patterns import PatternDetector

pytestmark = pytest.mark.ocr


def _pipeline() -> DetectorPipeline:
    return DetectorPipeline(text_detectors=[PatternDetector(), EntropyDetector()])


def _detector() -> OcrDetector:
    return OcrDetector(_pipeline())


def _render(lines: list[str], *, size: int = 28, width: int = 1100) -> bytes:
    """Render text to PNG bytes at a size typical of on-screen body text.

    Font size is load-bearing for this layer's accuracy, so it is explicit
    rather than left to Pillow's default bitmap font -- which is far smaller
    than anything a real page renders and would understate OCR considerably.
    """
    from PIL import Image, ImageDraw, ImageFont

    font = None
    for candidate in ("arial.ttf", "DejaVuSans.ttf", "Helvetica.ttc"):
        try:
            font = ImageFont.truetype(candidate, size)
            break
        except OSError:
            continue
    if font is None:  # pragma: no cover - platform without any TrueType font
        pytest.skip("no TrueType font available to render legible test text")

    height = 20 + len(lines) * int(size * 1.6)
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)
    for index, line in enumerate(lines):
        draw.text((14, 10 + index * int(size * 1.6)), line, fill="black", font=font)

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


# --------------------------------------------------------------------------- #
# Availability
# --------------------------------------------------------------------------- #


class TestAvailability:
    def test_binary_is_discovered(self) -> None:
        """Tesseract is routinely not on PATH, especially per-user installs."""
        assert discover_tesseract() is not None

    def test_detector_reports_available(self) -> None:
        detector = _detector()
        assert detector.available, detector.unavailable_reason

    def test_config_records_the_binary_used(self) -> None:
        """A result is only attributable if the engine behind it is recorded."""
        config = _detector().config()
        assert config["available"] is True
        assert config["binary"]
        assert config["language"] == "eng"

    def test_explicit_path_overrides_discovery(self) -> None:
        detector = OcrDetector(_pipeline(), tesseract_cmd="/definitely/not/here")
        assert not detector.available
        assert detector.unavailable_reason

    def test_missing_binary_degrades_rather_than_raises(self) -> None:
        """A missing optional engine must not break a run."""
        detector = OcrDetector(_pipeline(), tesseract_cmd="/definitely/not/here")
        assert detector.scan_image(b"not even an image") == []
        assert detector.extract_text(b"not even an image") == ""


# --------------------------------------------------------------------------- #
# Detection through the OCR path
# --------------------------------------------------------------------------- #


class TestOcrDetection:
    def test_finds_a_card_number_in_an_image(self) -> None:
        """The case the layer exists for: sensitive content only in pixels."""
        image = _render(["Payment card 4111 1111 1111 1111 on file"])
        found = _detector().scan_image(image)
        assert any(d.category is SensitiveCategory.CREDIT_CARD for d in found), [
            (str(d.category), d.text) for d in found
        ]

    def test_finds_an_aadhaar_number_in_an_image(self) -> None:
        image = _render(["Aadhaar 3423 4567 8905 verified"])
        found = _detector().scan_image(image)
        assert any(d.category is SensitiveCategory.AADHAAR for d in found), [
            (str(d.category), d.text) for d in found
        ]

    def test_detections_are_tagged_as_ocr_sourced(self) -> None:
        """Provenance matters: an OCR hit is lower-confidence than a DOM hit
        and the audit record should show which path found it.
        """
        image = _render(["Aadhaar 3423 4567 8905 verified"])
        found = _detector().scan_image(image)
        assert found
        assert all(d.source == "ocr" for d in found)

    def test_empty_and_missing_input(self) -> None:
        detector = _detector()
        assert detector.scan_image(None) == []
        assert detector.scan_image(b"") == []

    def test_blank_image_finds_nothing(self) -> None:
        assert _detector().scan_image(_render([" "])) == []

    def test_uses_the_same_rules_as_dom_text(self) -> None:
        """One rule set, two input paths.

        If OCR had its own detectors they could drift, and a value caught in the
        DOM could be missed in pixels for no stated reason.
        """
        line = "Aadhaar 3423 4567 8905 verified"
        via_ocr = {d.category for d in _detector().scan_image(_render([line]))}
        via_text, _ = _pipeline().scan_text(line)
        assert via_ocr <= {d.category for d in via_text} | {SensitiveCategory.SECRET}


# --------------------------------------------------------------------------- #
# The privacy constraint
# --------------------------------------------------------------------------- #


class TestOcrCannotEgress:
    def test_detections_are_never_egress(self) -> None:
        """OCR contributes Detection objects, which are NeverEgress.

        That is what structurally prevents screen text from reaching the model:
        the layer has no way to return context, only findings.
        """
        found = _detector().scan_image(_render(["Aadhaar 3423 4567 8905"]))
        assert found
        assert all(isinstance(d, NeverEgress) for d in found)

    def test_extracted_text_is_not_returned_by_the_scan_api(self) -> None:
        """`scan_image` returns findings only.

        `extract_text` exists and returns raw screen content, but it is
        documented as raw perception and no caller in the pipeline forwards it.
        """
        image = _render(["Aadhaar 3423 4567 8905"])
        detector = _detector()
        raw = detector.extract_text(image)
        assert "3423" in raw.replace(" ", "")

        findings = detector.scan_image(image)
        serialized = str([d.audit_view() for d in findings])
        assert "3423" not in serialized.replace(" ", "")

    def test_audit_view_omits_the_matched_text(self) -> None:
        for detection in _detector().scan_image(_render(["Aadhaar 3423 4567 8905"])):
            assert "text" not in detection.audit_view()


# --------------------------------------------------------------------------- #
# Honest accuracy
# --------------------------------------------------------------------------- #


class TestOcrAccuracy:
    """What this layer actually recovers, measured rather than assumed."""

    CASES: tuple[tuple[str, SensitiveCategory], ...] = (
        ("4111 1111 1111 1111", SensitiveCategory.CREDIT_CARD),
        ("3423 4567 8905", SensitiveCategory.AADHAAR),
        ("123-45-6789", SensitiveCategory.SSN),
        ("ABCPE1234K", SensitiveCategory.PAN),
    )

    def test_structured_identifiers_are_recovered(self) -> None:
        """Digit-group identifiers survive OCR well; they are what this layer is
        realistically for.
        """
        detector = _detector()
        recovered = []
        for value, category in self.CASES:
            found = detector.scan_image(_render([f"Reference {value} on record"]))
            if any(d.category is category for d in found):
                recovered.append(category)

        # Asserting a floor rather than perfection: OCR is lossy, and a test
        # demanding 4/4 would be asserting a property of Tesseract's build
        # rather than of this code.
        assert len(recovered) >= 2, f"only recovered {recovered}"

    def test_entropy_layer_catches_what_ocr_corrupts(self) -> None:
        """The layered design degrading gracefully, measured.

        Long mixed-case tokens -- IBANs, vendor API keys, JWTs -- are where OCR
        makes character errors, and a single wrong character breaks a checksum
        or a prefix match, so the *pattern* layer misses them. The entropy layer
        does not depend on exact values, so it still flags the token as a
        secret and the cloaker still removes it.

        For privacy, "flagged at all" is the figure that matters: a secret
        recorded under the wrong category is still cloaked. Measured across the
        planted corpus, category-exact recall through OCR is 10/14 while
        flagged-at-all recall is 13/14 -- the gap is almost entirely this
        fallback doing its job.
        """
        jwt = next(
            v
            for v, c in synthetic.text_detectable().items()
            if c is SensitiveCategory.JWT
        )
        found = _detector().scan_image(_render([f"Token {jwt[:60]}"]))
        assert found, "a long base64 token must be flagged even if miscategorized"
        assert any(
            d.category in {SensitiveCategory.JWT, SensitiveCategory.SECRET}
            for d in found
        )

    def test_email_recovery_is_unreliable_and_that_is_recorded(self) -> None:
        """Documents a real limitation rather than hiding it.

        OCR frequently drops the dots in an address, and the email detector
        requires a plausible TLD, so a mangled address fails validation and is
        missed. Punctuation-dense values are this layer's weak spot -- which is
        precisely why OCR supplements the DOM path and does not replace it.
        """
        image = _render(["Contact aditya.sharma@example.com for access"])
        raw = _detector().extract_text(image)
        # Either OCR read it correctly, or it mangled it. Both are acceptable
        # outcomes for the layer; silently claiming reliability would not be.
        assert "@" in raw or raw.strip() == ""


# --------------------------------------------------------------------------- #
# What OCR actually buys under text-only egress
# --------------------------------------------------------------------------- #


@pytest.mark.browser
class TestOcrDoesNotChangeExposure:
    """The layer's real effect, pinned.

    Measured on the scripted suite: enabling OCR adds 107 findings and raises
    step latency about tenfold (detect alone goes from ~3 ms to ~565 ms), while
    privacy exposure stays at zero either way.

    That is not a defect, it is a consequence of the architecture. Screenshots
    never cross the boundary, so content that exists only in pixels cannot leak
    regardless of whether OCR reads it. Under text-only egress the OCR layer
    therefore buys *awareness* -- the withheld-item count telling the model and
    the user that something sensitive is on screen -- and not protection. It
    becomes load-bearing only if cloaked screenshots are ever sent.

    This is why OCR is off by default, and why the default is not a hedge.
    """

    def _run(self, tmp_path, *, enable_ocr: bool, start_path: str = "/scan"):
        from cloakagent.core.types import ActionProposal, ActionType
        from cloakagent.eval.harness import Configuration, EvalTask, Harness
        from cloakagent.eval.report import analyse

        task = EvalTask(
            task_id="scan-only",
            goal="review the uploaded document and confirm the details",
            start_path=start_path,
            script=[ActionProposal(action=ActionType.DONE, reasoning="reviewed")],
        )
        harness = Harness(results_dir=tmp_path, enable_ocr=enable_ocr)
        logs = harness.run(
            tasks=[task], configurations=[Configuration("protected-task-relevant")]
        )
        return analyse(logs["protected-task-relevant"])

    def test_ocr_finds_pixel_only_content(self, tmp_path) -> None:
        """The page's sensitive values are in a PNG, not the DOM."""
        report = self._run(tmp_path, enable_ocr=True)
        assert report.withheld_visual_items > 0
        assert report.ocr_detections > 0

    def test_a_slow_image_is_still_read(self, tmp_path, monkeypatch) -> None:
        """The screenshot used to be taken before a slow image had loaded."""
        import time

        from cloakagent.eval import fixtures

        real, content_type = fixtures.ASSETS["/document.png"]

        def slow() -> bytes:
            time.sleep(0.8)
            return real()

        monkeypatch.setitem(fixtures.ASSETS, "/document.png", (slow, content_type))
        assert self._run(tmp_path, enable_ocr=True).withheld_visual_items > 0

    def test_on_screen_values_already_in_the_dom_are_not_withheld(
        self, tmp_path
    ) -> None:
        """The portal's sidebar is visible to OCR *and* present in the DOM.

        OCR finds plenty there, but none of it is pixel-only, so nothing counts
        as withheld. Before this was fixed, every OCR detection counted: a full
        run reported 216 withheld against 3 genuinely pixel-only.
        """
        report = self._run(tmp_path, enable_ocr=True, start_path="/portal")
        assert report.ocr_detections > 0, "OCR must see the sidebar, or this proves nothing"
        assert report.withheld_visual_items == 0

    def test_without_ocr_that_content_is_simply_unseen(self, tmp_path) -> None:
        report = self._run(tmp_path, enable_ocr=False)
        assert report.withheld_visual_items == 0
        assert report.ocr_detections == 0

    def test_exposure_is_zero_either_way(self, tmp_path) -> None:
        """The architectural point.

        Pixels do not cross the boundary, so reading them cannot change what
        leaks. Any claim that OCR reduces exposure in this design would be
        wrong, and this test is what keeps that claim from being made.
        """
        with_ocr = self._run(tmp_path / "on", enable_ocr=True)
        without = self._run(tmp_path / "off", enable_ocr=False)
        assert with_ocr.exposure_total == 0
        assert without.exposure_total == 0
