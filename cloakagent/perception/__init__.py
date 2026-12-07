"""On-device browser perception.

Everything in this package runs locally and produces `RawObservation`, which is
`NeverEgress`. Nothing here can reach the model except by passing through the
cloaker, the minimizer, and the boundary first.
"""

from cloakagent.perception.browser import BrowserObserver
from cloakagent.perception.manifest import ManifestBuilder

__all__ = ["BrowserObserver", "ManifestBuilder"]
