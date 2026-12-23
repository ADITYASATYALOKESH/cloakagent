"""The Anthropic adapter -- the default remote backend.

A remote model is what makes the privacy boundary meaningful. If the model were
local there would be no untrusted side to defend and the exposure metrics would
be vacuous, so this is the adapter the evaluation is designed around.

The action proposal is produced under a structured-output constraint rather than
parsed from prose. That removes a whole failure class: the model cannot return a
proposal that fails validation, so a malformed action is not a case the agent
loop has to handle.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from cloakagent.core.errors import LLMError, LLMOutputError
from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext
from cloakagent.llm.base import SYSTEM_PROMPT, LLMResult, ProposedAction

DEFAULT_MODEL = "claude-opus-5"

# Generous because thinking is on by default on this model family and
# `max_tokens` bounds thinking *plus* the response. A budget sized for the JSON
# alone would truncate mid-thought and surface as a parse failure.
DEFAULT_MAX_TOKENS = 8192

# A single next-action decision does not need deep deliberation, and per-step
# latency is a reported metric. `medium` keeps steps responsive; raise it for
# harder task suites.
DEFAULT_EFFORT = "medium"


class AnthropicAdapter:
    """Reasoning backed by the Anthropic Messages API."""

    name = "anthropic"

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        effort: str = DEFAULT_EFFORT,
        system_prompt: str = SYSTEM_PROMPT,
        api_key: str | None = None,
        client: Any | None = None,
        max_retries: int = 2,
    ) -> None:
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        self.system_prompt = system_prompt
        self.max_retries = max_retries
        self._client = client
        self._api_key = api_key

    # -- client ------------------------------------------------------------ #

    @property
    def client(self) -> Any:
        """The SDK client, constructed on first use.

        Built lazily so importing the adapter costs nothing and so a missing
        credential surfaces when a request is actually attempted rather than at
        import time.
        """
        if self._client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover
                raise LLMError(
                    "The anthropic package is required for this adapter. "
                    "Install project dependencies, or use the ollama/mock adapter."
                ) from exc
            kwargs: dict[str, Any] = {"max_retries": self.max_retries}
            if self._api_key:
                kwargs["api_key"] = self._api_key
            # A bare constructor resolves ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN,
            # or an `ant auth login` profile, in that order.
            self._client = anthropic.Anthropic(**kwargs)
        return self._client

    # -- reasoning --------------------------------------------------------- #

    def propose(self, context: SanitizedContext) -> LLMResult:
        """Ask the model for the next action.

        Accepts only `SanitizedContext`. The caller must have cleared
        `PrivacyBoundary` first; this adapter does not re-run the gate, because a
        second implicit check would make it ambiguous which one enforced the
        guarantee.
        """
        payload = context.render()
        started = time.perf_counter()

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=[
                    {
                        "type": "text",
                        "text": self.system_prompt,
                        # The system prompt is byte-identical on every step of
                        # every task, so it is the natural cache prefix. Note the
                        # model family has a minimum cacheable prefix; a short
                        # prompt simply will not cache, reported as
                        # cache_read_input_tokens staying at zero.
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                messages=[{"role": "user", "content": payload}],
                output_config={
                    "effort": self.effort,
                    "format": {
                        "type": "json_schema",
                        "schema": ProposedAction.json_schema(),
                    },
                },
            )
        except Exception as exc:
            raise self._translate(exc) from exc

        latency_ms = (time.perf_counter() - started) * 1000.0
        return self._interpret(response, latency_ms)

    # -- response handling ------------------------------------------------- #

    def _interpret(self, response: Any, latency_ms: float) -> LLMResult:
        usage = getattr(response, "usage", None)
        stop_reason = getattr(response, "stop_reason", None)

        result = LLMResult(
            proposal=ActionProposal(action=ActionType.ABORT),
            model=getattr(response, "model", self.model),
            input_tokens=getattr(usage, "input_tokens", 0) or 0,
            output_tokens=getattr(usage, "output_tokens", 0) or 0,
            cached_tokens=getattr(usage, "cache_read_input_tokens", 0) or 0,
            latency_ms=latency_ms,
            raw_stop_reason=stop_reason,
        )

        # Check the stop reason before touching content. A declined request
        # returns a successful HTTP response whose content may be empty, so
        # indexing into it first would raise on a case that is not an error.
        if stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) or "unspecified"
            return result.model_copy(
                update={
                    "refused": True,
                    "proposal": ActionProposal(
                        action=ActionType.ABORT,
                        reasoning=(
                            f"The model declined this request "
                            f"(category: {category}). Aborting rather than retrying."
                        ),
                    ),
                }
            )

        if stop_reason == "max_tokens":
            raise LLMOutputError(
                f"Response hit the {self.max_tokens}-token cap before completing. "
                f"Raise max_tokens or lower effort from {self.effort!r}."
            )

        text = self._extract_text(response)
        if not text:
            raise LLMOutputError(
                f"No text content in response (stop_reason={stop_reason!r})."
            )

        try:
            proposed = ProposedAction.model_validate_json(text)
        except Exception as exc:
            raise LLMOutputError(
                f"Response did not satisfy the action schema: {type(exc).__name__}"
            ) from exc

        return result.model_copy(update={"proposal": proposed.to_proposal()})

    @staticmethod
    def _extract_text(response: Any) -> str:
        """Pull the JSON text out of the response.

        Iterates rather than indexing `content[0]`: with thinking enabled the
        first block is a thinking block, so position is not a reliable way to
        find the answer.
        """
        parts: list[str] = []
        for block in getattr(response, "content", None) or []:
            if getattr(block, "type", None) == "text":
                parts.append(getattr(block, "text", "") or "")
        return "".join(parts).strip()

    def _translate(self, exc: Exception) -> Exception:
        """Map SDK errors onto CloakAgent errors, most specific first.

        Collapsing these into one class would lose the distinction between a
        retryable failure and a configuration mistake, which is exactly what a
        caller needs in order to respond sensibly.
        """
        try:
            import anthropic
        except ImportError:  # pragma: no cover
            return LLMError(f"LLM request failed: {exc}")

        if isinstance(exc, anthropic.AuthenticationError):
            return LLMError(
                "Authentication failed. Set ANTHROPIC_API_KEY, or run `ant auth login`."
            )
        if isinstance(exc, anthropic.NotFoundError):
            return LLMError(
                f"Model {self.model!r} was not found. Check the model id."
            )
        if isinstance(exc, anthropic.BadRequestError):
            return LLMError(f"Request rejected: {exc}")
        if isinstance(exc, anthropic.RateLimitError):
            retry_after = "unknown"
            response = getattr(exc, "response", None)
            if response is not None:
                retry_after = response.headers.get("retry-after", "unknown")
            return LLMError(f"Rate limited; retry after {retry_after}s.")
        if isinstance(exc, anthropic.APIConnectionError):
            return LLMError("Could not reach the API. Check network connectivity.")
        if isinstance(exc, anthropic.APIStatusError):
            return LLMError(f"API error {exc.status_code}: {exc.message}")
        return LLMError(f"LLM request failed: {type(exc).__name__}: {exc}")

    def config(self) -> dict[str, Any]:
        """Reported with the run, so a result is attributable to its settings."""
        schema = json.dumps(ProposedAction.json_schema(), sort_keys=True)
        return {
            "adapter": self.name,
            "model": self.model,
            "max_tokens": self.max_tokens,
            "effort": self.effort,
            # The schema is pinned by hash rather than inlined: it is long, and
            # what the record needs to show is that it did not change between
            # runs being compared.
            "schema_sha256": hashlib.sha256(schema.encode()).hexdigest()[:16],
        }
