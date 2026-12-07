"""The privacy layer: detection, cloaking, vault, minimization, and the boundary.

This package has no dependency on the LLM layer or the executor. That isolation
is deliberate -- the privacy guarantees should be auditable without reading the
agent, and testable without a browser or a model.
"""
