"""Detector protocol and the pipeline that merges their findings."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import Field

from cloakagent.core.types import (
    Detection,
    ManifestElement,
    NeverEgress,
    RawObservation,
    SensitiveCategory,
)


@runtime_checkable
class Detector(Protocol):
    """A text-scanning detection layer."""

    name: str

    def scan(self, text: str, source: str = "dom") -> list[Detection]:
        """Return every sensitive span found in `text`."""
        ...


@runtime_checkable
class ElementDetector(Protocol):
    """A detection layer that reads element attributes rather than text.

    Separate from `Detector` because the structural layer's whole value is that it
    identifies a credential field *without* reading its value.
    """

    name: str

    def classify(self, element: ManifestElement) -> SensitiveCategory | None:
        """Return the category this element collects, or None."""
        ...


class ScanResult(NeverEgress):
    """Merged output of one full pipeline pass over an observation."""

    detections: list[Detection] = Field(default_factory=list)
    element_categories: dict[str, SensitiveCategory] = Field(default_factory=dict)
    failed_detectors: list[str] = Field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.detections)

    def by_field(self) -> dict[str, list[Detection]]:
        """Group detections by the text their offsets index into.

        This is what the cloaker iterates: each field's detections are applied to
        that field's own string.
        """
        grouped: dict[str, list[Detection]] = {}
        for d in self.detections:
            grouped.setdefault(d.field, []).append(d)
        for dets in grouped.values():
            dets.sort(key=lambda d: d.start)
        return grouped

    def by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for d in self.detections:
            counts[str(d.category)] = counts.get(str(d.category), 0) + 1
        return counts

    def audit_view(self) -> dict[str, object]:
        return {
            "detections": len(self.detections),
            "by_category": self.by_category(),
            "sensitive_elements": len(self.element_categories),
            "failed_detectors": self.failed_detectors,
        }


class DetectorPipeline:
    """Runs every detection layer and merges overlapping findings.

    Fail-closed semantics: when a detector raises, the text it was scanning is
    marked sensitive in its entirety. This degrades usefulness rather than
    privacy, which is the correct direction for this system to fail -- a crash in
    the NER model should make the agent less capable, never less careful.
    """

    def __init__(
        self,
        text_detectors: list[Detector] | None = None,
        element_detectors: list[ElementDetector] | None = None,
        *,
        fail_closed: bool = True,
        min_confidence: float = 0.0,
    ) -> None:
        self.text_detectors = list(text_detectors or [])
        self.element_detectors = list(element_detectors or [])
        self.fail_closed = fail_closed
        self.min_confidence = min_confidence

    # -- scanning ---------------------------------------------------------- #

    def scan_text(
        self, text: str, source: str = "dom", field: str = "dom_text"
    ) -> tuple[list[Detection], list[str]]:
        """Scan one string with every text detector. Returns (merged, failed)."""
        if not text:
            return [], []

        found: list[Detection] = []
        failed: list[str] = []

        for det in self.text_detectors:
            try:
                produced = det.scan(text, source)
            except Exception:
                failed.append(det.name)
                if self.fail_closed:
                    found.append(
                        Detection(
                            start=0,
                            end=len(text),
                            category=SensitiveCategory.SECRET,
                            confidence=1.0,
                            detector=f"{det.name}:failed-closed",
                            text=text,
                            source=source,
                            field=field,
                        )
                    )
                continue
            # Detectors are not required to know which field they are scanning;
            # the pipeline owns that bookkeeping so a detector cannot get it wrong.
            found.extend(d.model_copy(update={"field": field}) for d in produced)

        kept = [d for d in found if d.confidence >= self.min_confidence]
        return self.merge(kept), failed

    def scan_elements(
        self, elements: list[ManifestElement]
    ) -> tuple[dict[str, SensitiveCategory], list[str]]:
        """Classify elements by the category of data they collect."""
        categories: dict[str, SensitiveCategory] = {}
        failed: list[str] = []

        for det in self.element_detectors:
            for el in elements:
                try:
                    category = det.classify(el)
                except Exception:
                    if det.name not in failed:
                        failed.append(det.name)
                    if self.fail_closed:
                        categories[el.ref] = SensitiveCategory.SECRET
                    continue
                if category is not None:
                    categories.setdefault(el.ref, category)

        return categories, failed

    def scan(self, observation: RawObservation) -> ScanResult:
        """Full pass: element attributes first, then every scannable text."""
        element_categories, failed = self.scan_elements(observation.elements)

        detections: list[Detection] = []
        for field, source, text in observation.scannable_texts():
            found, text_failed = self.scan_text(text, source, field)
            detections.extend(found)
            failed.extend(f for f in text_failed if f not in failed)

        return ScanResult(
            detections=self.merge(detections),
            element_categories=element_categories,
            failed_detectors=failed,
        )

    # -- merging ----------------------------------------------------------- #

    @staticmethod
    def merge(detections: list[Detection]) -> list[Detection]:
        """Resolve overlapping spans, keeping the most important detection.

        Priority is credential-ness first, then confidence, then span length.
        Credential-ness outranks confidence because a low-confidence password hit
        overlapping a high-confidence person-name hit should still be treated as a
        password -- misclassifying a secret as a name would let it cloak under a
        category the policy engine does not guard.
        """
        if not detections:
            return []

        ordered = sorted(
            detections,
            key=lambda d: (
                d.category.is_credential,
                d.confidence,
                d.end - d.start,
            ),
            reverse=True,
        )

        kept: list[Detection] = []
        for candidate in ordered:
            if not any(candidate.overlaps(k) for k in kept):
                kept.append(candidate)

        return sorted(kept, key=lambda d: (d.start, d.end))
