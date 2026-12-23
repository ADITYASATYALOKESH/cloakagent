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

import difflib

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
        """Replace detected spans, and any saved secret, with placeholders.

        Saved secrets are found by value, so one that matches no detector is
        still replaced. Where a detection overlaps one, the two are merged and
        the secret's own placeholder is used, so neither leaves a fragment.
        """
        if not text:
            return text

        spans: list[tuple[int, int, str | None, Detection | None]] = [
            (start, end, placeholder, None)
            for start, end, placeholder in self.vault.seeded_spans(text)
        ]
        spans += [
            (d.start, d.end, None, d)
            for d in detections
            if d.confidence >= self.min_confidence and 0 <= d.start < d.end <= len(text)
        ]

        known = any(placeholder for _, _, placeholder, _ in spans)
        if known:
            merged: list[tuple[int, int, str | None, Detection | None]] = []
            for span in sorted(spans, key=lambda s: (s[0], -s[1])):
                if merged and span[0] < merged[-1][1] and (span[2] or merged[-1][2]):
                    last = merged[-1]
                    merged[-1] = (last[0], max(last[1], span[1]), last[2] or span[2], None)
                else:
                    merged.append(span)
            spans = merged

        out = text
        for start, end, placeholder, det in sorted(spans, key=lambda s: s[0], reverse=True):
            if placeholder is None and det is not None:
                placeholder = self.vault.store(det.text, det.category)
            out = f"{out[:start]}{placeholder}{out[end:]}"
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
        withheld = self.count_withheld(observation, ocr_detections or [])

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

    # Below this many alphanumerics, finding an OCR value inside the page text
    # proves nothing -- "417" occurs in any page with numbers -- so a short value
    # is conservatively counted as withheld rather than assumed already handled.
    MIN_MATCHABLE_CHARS = 6

    # Fuzzy matching is confined to long mixed letter/digit tokens -- keys,
    # IBANs, JWTs -- which is where OCR misreads characters (I/l, B/8). Purely
    # numeric identifiers must match exactly: a card number one digit off is a
    # different card, and treating it as "already on the page" would hide a
    # genuinely pixel-only value.
    FUZZY_MIN_CHARS = 16
    FUZZY_COVERAGE = 0.8

    @classmethod
    def count_withheld(
        cls, observation: RawObservation, ocr_detections: list[Detection]
    ) -> int:
        """Distinct OCR findings that the text channel does not carry.

        Counting every OCR detection would also count everything visible on
        screen that is *also* in the DOM -- values the text path already found
        and cloaked -- and overstate, both in the report and in the note sent to
        the model, what exists only as pixels. On the fixture suite that was 216
        reported against 3 genuinely pixel-only.

        Comparison is on letters and digits only, case-folded: OCR routinely
        drops or inserts spaces and punctuation ("3423 4567 8905" read as
        "342345678905"). Long mixed tokens may also match approximately, since
        OCR corrupts those characters. Anything still unmatched is counted, so
        the residual error is an overcount -- the safe direction for a figure
        whose job is to say that something was withheld.
        """
        texts = [text for _field, _source, text in observation.scannable_texts()]
        haystack = "\n".join(cls._alnum(text) for text in texts)
        tokens = {
            key
            for text in texts
            for word in text.split()
            if len(key := cls._alnum(word)) >= cls.MIN_MATCHABLE_CHARS
        }

        withheld: set[str] = set()
        for detection in ocr_detections:
            key = cls._alnum(detection.text)
            if not key:
                continue
            carried = len(key) >= cls.MIN_MATCHABLE_CHARS and (
                key in haystack or cls._fuzzy_carried(key, tokens)
            )
            if not carried:
                withheld.add(key)
        return len(withheld)

    @classmethod
    def _fuzzy_carried(cls, key: str, tokens: set[str]) -> bool:
        """Whether an OCR-corrupted long token is plausibly one on the page."""
        mixed = any(c.isalpha() for c in key) and any(c.isdigit() for c in key)
        if len(key) < cls.FUZZY_MIN_CHARS or not mixed:
            return False
        for token in tokens:
            if len(token) < cls.FUZZY_COVERAGE * len(key):
                continue
            matcher = difflib.SequenceMatcher(None, key, token, autojunk=False)
            matched = sum(block.size for block in matcher.get_matching_blocks())
            if matched >= cls.FUZZY_COVERAGE * len(key):
                return True
        return False

    @staticmethod
    def _alnum(text: str) -> str:
        return "".join(c for c in text.casefold() if c.isalnum())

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

    def seed_bound(
        self, secrets: list[tuple[SensitiveCategory, str, list[str]]]
    ) -> list[str]:
        """Seed values that are each bound to the origins they belong to.

        Used for secrets loaded from the persistent store. Returns the
        placeholders in input order, which is all a caller may show.
        """
        return [
            self.vault.store(value, category, seeded=True, bind_origins=origins)
            for category, value, origins in secrets
            if value
        ]
