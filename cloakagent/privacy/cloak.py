"""The cloaking engine.

Replaces every detected sensitive span with a stable, typed placeholder, writing
the real value into the vault on the way through. `aditya@example.com` becomes
`[EMAIL_1]` before anything reaches the model.

Replacements are applied right-to-left within each text, so earlier offsets stay
valid as later ones are rewritten. That detail is the difference between a
correct cloaker and one that corrupts text as soon as a page contains two
sensitive values.
"""

from __future__ import annotations

from cloakagent.core.types import (
    CloakedManifest,
    Detection,
    ManifestElement,
    RawObservation,
    SensitiveCategory,
)
from cloakagent.privacy.detectors.base import ScanResult
from cloakagent.privacy.vault import Vault


class Cloaker:
    """Turns a raw observation into a cloaked manifest."""

    def __init__(self, vault: Vault, *, min_confidence: float = 0.5) -> None:
        self.vault = vault
        self.min_confidence = min_confidence

    # -- text -------------------------------------------------------------- #

    def cloak_text(self, text: str, detections: list[Detection]) -> str:
        """Replace each detected span in `text` with its placeholder."""
        if not text or not detections:
            return text

        eligible = [
            d
            for d in detections
            if d.confidence >= self.min_confidence and 0 <= d.start < d.end <= len(text)
        ]
        if not eligible:
            return text

        out = text
        for det in sorted(eligible, key=lambda d: d.start, reverse=True):
            placeholder = self.vault.store(det.text, det.category)
            out = out[: det.start] + placeholder + out[det.end :]
        return out

    # -- elements ---------------------------------------------------------- #

    def cloak_element(
        self,
        element: ManifestElement,
        scan: ScanResult,
        grouped: dict[str, list[Detection]],
    ) -> ManifestElement:
        """Cloak one element's label and value.

        An element whose *field type* collects a credential is marked rather than
        cloaked. Its value is dropped entirely: the model needs to know "this is
        where the password goes", and it needs nothing else. Telling it
        `[PASSWORD_1]` is already in the field would invite it to assume the field
        is filled when it is not.
        """
        category = scan.element_categories.get(element.ref)
        structurally_sensitive = category is not None

        name = self.cloak_text(element.name, grouped.get(f"el:{element.ref}:name", []))

        if category is not None and category.is_credential:
            value: str | None = None
        else:
            value = self.cloak_text(
                element.value or "", grouped.get(f"el:{element.ref}:value", [])
            ) or None

        return element.model_copy(
            update={
                "name": name,
                "value": value,
                "structurally_sensitive": structurally_sensitive,
                "cloaked": True,
            }
        )

    # -- full observation -------------------------------------------------- #

    def apply(
        self,
        observation: RawObservation,
        scan: ScanResult,
        *,
        ocr_detections: list[Detection] | None = None,
    ) -> CloakedManifest:
        """Produce a cloaked manifest from a raw observation and its scan."""
        grouped = scan.by_field()

        title = self.cloak_text(observation.title, grouped.get("title", []))
        page_text = self.cloak_text(observation.dom_text, grouped.get("dom_text", []))
        elements = [self.cloak_element(el, scan, grouped) for el in observation.elements]

        # Content OCR found on screen but absent from the text manifest cannot be
        # cloaked in place -- it lives in pixels, not in any string the model will
        # receive. The count is reported so the model knows something was withheld
        # without learning anything about it.
        withheld = len(ocr_detections or [])

        return CloakedManifest(
            host=observation.host,
            title=title,
            page_text=page_text,
            elements=elements,
            # Only the user-authorized values are advertised; observed ones
            # still appear inline where they replaced content.
            placeholders=self.vault.offered_placeholders(),
            detections_applied=sum(
                1 for d in scan.detections if d.confidence >= self.min_confidence
            ),
            withheld_visual_items=withheld,
        )

    @staticmethod
    def passthrough(observation: RawObservation) -> CloakedManifest:
        """Build an *uncloaked* manifest for the raw-context baseline.

        This is what a conventional computer-use agent perceives: the page text
        and every element value, verbatim. It exists only so the evaluation has
        something to measure against, and it is a static method with an explicit
        name so it can never be reached by defaulting -- producing an unsanitized
        manifest requires asking for one.
        """
        return CloakedManifest(
            host=observation.host,
            title=observation.title,
            page_text=observation.dom_text,
            elements=list(observation.elements),
            placeholders=[],
            detections_applied=0,
        )

    # -- verification ------------------------------------------------------ #

    def seed(self, values: dict[SensitiveCategory, str]) -> dict[SensitiveCategory, str]:
        """Pre-load the vault with values the user has authorized the agent to use.

        This is how credentials enter the system: the user supplies them out of
        band, the vault holds them encrypted, and the model only ever learns that
        `[PASSWORD_1]` exists. The model cannot read a value it was never given.

        Stored as `seeded`, which is what makes them the only placeholders
        advertised to the model -- see `VaultEntry.seeded`.
        """
        return {
            cat: self.vault.store(val, cat, seeded=True)
            for cat, val in values.items()
            if val
        }
