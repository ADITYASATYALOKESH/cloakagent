"""Layer 3 -- Shannon-entropy secret detection.

Catches generated secrets that match no known vendor prefix: self-hosted service
tokens, session identifiers, and internal credentials. This is the lowest-
precision layer of the five, so it is deliberately conservative and its
thresholds are reported configuration parameters rather than hidden constants --
a reader of the evaluation needs to know how aggressive this layer was set.
"""

from __future__ import annotations

import math
import re

from cloakagent.core.types import Detection, SensitiveCategory

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{16,}")

# Words of this shape appear constantly in page markup and would otherwise be
# flagged on every observation.
_COMMON_NON_SECRETS = frozenset(
    {
        "administrator", "authentication", "authorization", "configuration",
        "documentation", "implementation", "initialization", "internationalization",
        "notifications", "subscriptions", "recommendations", "advertisement",
        "acknowledgement", "representative", "responsibilities", "characteristics",
        "undefined", "javascript", "stylesheet", "placeholder", "transparent",
        "xmlhttprequest", "contenteditable", "autocomplete",
    }
)


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def character_classes(s: str) -> int:
    """Count of distinct character classes present (lower/upper/digit/symbol)."""
    return sum(
        [
            any(c.islower() for c in s),
            any(c.isupper() for c in s),
            any(c.isdigit() for c in s),
            any(not c.isalnum() for c in s),
        ]
    )


class EntropyDetector:
    """Flags high-entropy tokens that look generated rather than written."""

    name = "entropy"

    def __init__(
        self,
        *,
        min_length: int = 20,
        min_entropy: float = 3.6,
        min_character_classes: int = 2,
        require_digit: bool = True,
    ) -> None:
        self.min_length = min_length
        self.min_entropy = min_entropy
        self.min_character_classes = min_character_classes
        self.require_digit = require_digit

    def config(self) -> dict[str, float | int | bool]:
        """Report the active thresholds, for the evaluation record."""
        return {
            "min_length": self.min_length,
            "min_entropy": self.min_entropy,
            "min_character_classes": self.min_character_classes,
            "require_digit": self.require_digit,
        }

    def scan(self, text: str, source: str = "dom") -> list[Detection]:
        if not text:
            return []

        found: list[Detection] = []
        for match in _TOKEN_RE.finditer(text):
            token = match.group(0)
            if not self._is_probable_secret(token):
                continue
            entropy = shannon_entropy(token)
            found.append(
                Detection(
                    start=match.start(),
                    end=match.end(),
                    category=SensitiveCategory.SECRET,
                    confidence=self._confidence(entropy),
                    detector=self.name,
                    text=token,
                    source=source,
                )
            )
        return found

    def _is_probable_secret(self, token: str) -> bool:
        if len(token) < self.min_length:
            return False
        if token.lower() in _COMMON_NON_SECRETS:
            return False
        # A long run of a single class with no digits is almost always a word, an
        # identifier, or a CSS class name.
        if self.require_digit and not any(c.isdigit() for c in token):
            return False
        if character_classes(token) < self.min_character_classes:
            return False
        # snake_case and kebab-case identifiers are written, not generated.
        if re.fullmatch(r"[a-z0-9]+(?:[_-][a-z0-9]+)+", token):
            return False
        if shannon_entropy(token) < self.min_entropy:
            return False
        return True

    def _confidence(self, entropy: float) -> float:
        """Scale confidence with entropy, capped below the pattern layer's.

        An entropy hit should never outrank a checksum-validated pattern hit
        during overlap resolution, because the pattern layer knows *what* it
        found and this layer only knows that something looks random.
        """
        scaled = 0.5 + (entropy - self.min_entropy) * 0.12
        return max(0.5, min(0.85, scaled))
