"""Reasoning backends.

Every adapter accepts `SanitizedContext` and nothing else. That signature is one
half of the privacy boundary -- passing raw perception to a model is not a
mistake that typechecks. The other half is `PrivacyBoundary`, which must be
cleared before any adapter is called.
"""

from cloakagent.llm.base import LLMAdapter, LLMResult
from cloakagent.llm.mock import MockLLM

__all__ = ["LLMAdapter", "LLMResult", "MockLLM"]
