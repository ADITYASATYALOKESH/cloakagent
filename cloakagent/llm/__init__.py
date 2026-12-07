"""Reasoning backends.

Every adapter accepts `SanitizedContext` and nothing else. That signature is one
half of the privacy boundary -- passing raw perception to a model is not a
mistake that typechecks. The other half is `PrivacyBoundary`, which must be
cleared before any adapter is called.
"""

from cloakagent.llm.base import SYSTEM_PROMPT, LLMAdapter, LLMResult, ProposedAction
from cloakagent.llm.mock import MockLLM

__all__ = [
    "SYSTEM_PROMPT",
    "LLMAdapter",
    "LLMResult",
    "MockLLM",
    "ProposedAction",
    "build_adapter",
]


def build_adapter(backend: str = "anthropic", **kwargs: object) -> LLMAdapter:
    """Construct an adapter by name.

    The concrete adapters are imported here rather than at module scope so that
    neither the Anthropic SDK nor httpx is required to use the mock backend --
    which is what keeps the test suite runnable with no network and no
    credentials.
    """
    backend = backend.strip().lower()
    if backend == "anthropic":
        from cloakagent.llm.anthropic import AnthropicAdapter

        return AnthropicAdapter(**kwargs)  # type: ignore[arg-type]
    if backend == "ollama":
        from cloakagent.llm.ollama import OllamaAdapter

        return OllamaAdapter(**kwargs)  # type: ignore[arg-type]
    if backend == "mock":
        return MockLLM(**kwargs)  # type: ignore[arg-type]
    raise ValueError(
        f"Unknown LLM backend {backend!r}. Expected one of: anthropic, ollama, mock."
    )
