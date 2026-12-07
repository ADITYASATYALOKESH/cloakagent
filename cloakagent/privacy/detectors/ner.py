"""Layer 4 -- named-entity detection via Presidio and spaCy.

This layer exists for the categories no pattern can express. A name is only
identifiable as a name in context: "Bill" is a person, a statute, or an invoice
depending on the sentence around it, and no regular expression settles that.

Presidio's own recognizers for structured identifiers -- cards, IBANs, Aadhaar --
are deliberately left disabled. The pattern layer already covers those with
checksum validation, which is strictly more precise, and enabling both would
produce duplicate findings of differing quality over the same spans.
"""

from __future__ import annotations

from cloakagent.core.types import Detection, SensitiveCategory

# Only the categories that genuinely require context modelling.
_DEFAULT_ENTITIES = ("PERSON", "LOCATION", "ORGANIZATION", "NRP")

_ENTITY_MAP: dict[str, SensitiveCategory] = {
    "PERSON": SensitiveCategory.PERSON,
    "LOCATION": SensitiveCategory.LOCATION,
    "GPE": SensitiveCategory.LOCATION,
    "ORGANIZATION": SensitiveCategory.ORGANIZATION,
    "ORG": SensitiveCategory.ORGANIZATION,
    "NRP": SensitiveCategory.PERSON,
    "EMAIL_ADDRESS": SensitiveCategory.EMAIL,
    "PHONE_NUMBER": SensitiveCategory.PHONE,
    "CREDIT_CARD": SensitiveCategory.CREDIT_CARD,
    "IBAN_CODE": SensitiveCategory.IBAN,
    "US_SSN": SensitiveCategory.SSN,
    "US_PASSPORT": SensitiveCategory.PASSPORT,
    "IN_AADHAAR": SensitiveCategory.AADHAAR,
    "IN_PAN": SensitiveCategory.PAN,
    "IN_PASSPORT": SensitiveCategory.PASSPORT,
    "IP_ADDRESS": SensitiveCategory.IP_ADDRESS,
    "DATE_TIME": SensitiveCategory.DATE_OF_BIRTH,
    "LOCATION_ADDRESS": SensitiveCategory.ADDRESS,
}


class NerDetector:
    """Presidio-backed named-entity detection.

    The analyzer is constructed lazily. Loading a spaCy pipeline costs seconds and
    hundreds of megabytes, and the pattern and structural layers are useful on
    their own, so a missing model degrades this layer rather than the system.
    """

    name = "ner"

    def __init__(
        self,
        *,
        model: str = "en_core_web_sm",
        language: str = "en",
        entities: tuple[str, ...] = _DEFAULT_ENTITIES,
        min_confidence: float = 0.6,
    ) -> None:
        self.model = model
        self.language = language
        self.entities = entities
        self.min_confidence = min_confidence
        self._analyzer: object | None = None
        self._unavailable_reason: str | None = None

    # -- availability ------------------------------------------------------ #

    @property
    def available(self) -> bool:
        """True when the analyzer can be constructed."""
        return self._ensure_analyzer() is not None

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    def _ensure_analyzer(self) -> object | None:
        if self._analyzer is not None:
            return self._analyzer
        if self._unavailable_reason is not None:
            return None
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider

            provider = NlpEngineProvider(
                nlp_configuration={
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": self.language, "model_name": self.model}],
                }
            )
            engine = AnalyzerEngine(
                nlp_engine=provider.create_engine(),
                supported_languages=[self.language],
            )
            self._analyzer = engine
            return engine
        except Exception as exc:
            self._unavailable_reason = f"{type(exc).__name__}: {exc}"
            return None

    def config(self) -> dict[str, object]:
        return {
            "model": self.model,
            "entities": list(self.entities),
            "min_confidence": self.min_confidence,
            "available": self.available,
            "unavailable_reason": self._unavailable_reason,
        }

    # -- scanning ---------------------------------------------------------- #

    def scan(self, text: str, source: str = "dom") -> list[Detection]:
        if not text.strip():
            return []

        analyzer = self._ensure_analyzer()
        if analyzer is None:
            return []

        try:
            results = analyzer.analyze(  # type: ignore[attr-defined]
                text=text,
                language=self.language,
                entities=list(self.entities),
                score_threshold=self.min_confidence,
            )
        except Exception:
            # Surfaced to the pipeline, which applies fail-closed handling.
            raise

        found: list[Detection] = []
        for res in results:
            category = _ENTITY_MAP.get(res.entity_type)
            if category is None:
                continue
            found.append(
                Detection(
                    start=res.start,
                    end=res.end,
                    category=category,
                    confidence=float(res.score),
                    detector=f"{self.name}:{res.entity_type}",
                    text=text[res.start : res.end],
                    source=source,
                )
            )
        return found
