"""Layer 5 -- local-only OCR detection.

Reads the screenshot to find sensitive content that is visually present but
absent from the text manifest: canvas-rendered output, images of documents,
cross-origin iframes the accessibility tree does not expose, and text drawn into
WebGL surfaces.

This layer contributes *detections*, never context. Its output type is
`Detection`, which is `NeverEgress`, so OCR-extracted text has no path to the
model -- it can only cause an element to be cloaked or suppressed. That
constraint is enforced by the same type separation as everything else rather than
by convention.
"""

from __future__ import annotations

import io
import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

from cloakagent.core.types import Detection

if TYPE_CHECKING:
    from cloakagent.privacy.detectors.base import DetectorPipeline

# Tesseract is a system binary and is frequently not on PATH -- notably when it
# has been installed per-user, which is the only option on a machine where the
# installer cannot elevate. Searching the usual locations turns "OCR silently
# unavailable" into "OCR works", which is worth more than it costs.
_TESSERACT_CANDIDATES: tuple[str, ...] = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    "/usr/bin/tesseract",
    "/usr/local/bin/tesseract",
    "/opt/homebrew/bin/tesseract",
)


def discover_tesseract() -> str | None:
    """Locate the Tesseract binary, or None.

    Checks `TESSERACT_CMD` first so a user can be explicit, then PATH, then the
    conventional install locations including per-user ones under the home
    directory.
    """
    override = os.environ.get("TESSERACT_CMD")
    if override and Path(override).exists():
        return override

    on_path = shutil.which("tesseract")
    if on_path:
        return on_path

    home = Path.home()
    candidates = [
        *(Path(c) for c in _TESSERACT_CANDIDATES),
        home / "Tesseract-OCR" / "tesseract.exe",
        home / "AppData" / "Local" / "Programs" / "Tesseract-OCR" / "tesseract.exe",
        home / ".local" / "bin" / "tesseract",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


class OcrDetector:
    """Extracts screen text locally and scans it with the text detectors.

    Composes a `DetectorPipeline` rather than reimplementing detection, so the
    guarantee that OCR text is scanned exactly as DOM text is structural: there is
    only one set of rules, and both paths use it.
    """

    name = "ocr"

    def __init__(
        self,
        text_pipeline: DetectorPipeline,
        *,
        tesseract_cmd: str | None = None,
        language: str = "eng",
    ) -> None:
        self.text_pipeline = text_pipeline
        self.tesseract_cmd = tesseract_cmd
        self.language = language
        self._unavailable_reason: str | None = None
        self._checked = False

    # -- availability ------------------------------------------------------ #

    @property
    def available(self) -> bool:
        """True when Pillow, pytesseract, and the Tesseract binary are present."""
        if self._checked:
            return self._unavailable_reason is None
        self._checked = True
        try:
            import pytesseract
            from PIL import Image  # noqa: F401

            resolved = self.tesseract_cmd or discover_tesseract()
            if resolved:
                pytesseract.pytesseract.tesseract_cmd = resolved
                self.tesseract_cmd = resolved
            pytesseract.get_tesseract_version()
        except Exception as exc:
            self._unavailable_reason = f"{type(exc).__name__}: {exc}"
            return False
        return True

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    def config(self) -> dict[str, object]:
        # Resolve availability first: it is what runs discovery and populates
        # `tesseract_cmd`, so reading the path before it would report None.
        available = self.available
        return {
            "language": self.language,
            "binary": self.tesseract_cmd,
            "available": available,
            "unavailable_reason": self._unavailable_reason,
        }

    # -- scanning ---------------------------------------------------------- #

    def extract_text(self, image_bytes: bytes) -> str:
        """Run OCR and return the raw extracted text.

        This string is unsanitized screen content. Callers must treat it as raw
        perception: scan it, never forward it.
        """
        if not image_bytes or not self.available:
            return ""
        import pytesseract
        from PIL import Image

        with Image.open(io.BytesIO(image_bytes)) as img:
            return str(pytesseract.image_to_string(img, lang=self.language))

    def scan_image(self, image_bytes: bytes | None) -> list[Detection]:
        """Detect sensitive content visible in a screenshot."""
        if not image_bytes:
            return []
        text = self.extract_text(image_bytes)
        if not text.strip():
            return []
        detections, _failed = self.text_pipeline.scan_text(text, source="ocr")
        return detections
