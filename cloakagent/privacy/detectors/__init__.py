"""Five detection layers, cheapest and most precise first.

Ordering is not an optimization detail. The structural layer runs first because it
identifies credential *fields* from DOM attributes without reading their values,
so a password is recognized before its text is ever handled as a string.
"""

from cloakagent.privacy.detectors.base import Detector, DetectorPipeline

__all__ = ["Detector", "DetectorPipeline"]
