"""Local reasoning via Ollama.

Two uses. It makes the agent demonstrable with no network and no credentials,
which matters for a live demo. And it provides a fully-local ablation row in the
results table.

That row needs reading carefully: with a local model there is no untrusted
remote side, so privacy exposure to "the LLM" stops being the meaningful
quantity. It is a comparison of task capability, not of privacy.
"""

from __future__ import annotations

import json
import time
from typing import Any

from cloakagent.core.errors import LLMError, LLMOutputError
from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext
from cloakagent.llm.base import SYSTEM_PROMPT, LLMResult, ProposedAction

DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_HOST = "http://localhost:11434"


class OllamaAdapter:
    """Reasoning backed by a local Ollama server."""

    name = "ollama"

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        host: str = DEFAULT_HOST,
        system_prompt: str = SYSTEM_PROMPT,
        # CPU-only machines are slow, and a thinking model can spend minutes on
        # one step. Too short a limit measures the hardware, not the model.
        timeout: float = 600.0,
        num_ctx: int = 8192,
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.system_prompt = system_prompt
        self.timeout = timeout
        self.num_ctx = num_ctx

    @property
    def available(self) -> bool:
        """True when the server answers and has the configured model."""
        try:
            import httpx

            response = httpx.get(f"{self.host}/api/tags", timeout=5.0)
            response.raise_for_status()
            names = {m.get("name", "") for m in response.json().get("models", [])}
        except Exception:
            return False
        # Ollama reports "llama3.1:8b"; accept a bare family name too.
        return any(n == self.model or n.startswith(f"{self.model}:") for n in names)

    def propose(self, context: SanitizedContext) -> LLMResult:
        import httpx

        payload = context.render()
        started = time.perf_counter()

        try:
            response = httpx.post(
                f"{self.host}/api/chat",
                timeout=self.timeout,
                json={
                    "model": self.model,
                    "stream": False,
                    # Ollama enforces the schema server-side, which is what keeps
                    # this adapter comparable to the structured-output path
                    # rather than falling back to parsing prose.
                    "format": ProposedAction.json_schema(),
                    "options": {"num_ctx": self.num_ctx},
                    "messages": [
                        {"role": "system", "content": self.system_prompt},
                        {"role": "user", "content": payload},
                    ],
                },
            )
            response.raise_for_status()
            body = response.json()
        except httpx.ConnectError as exc:
            raise LLMError(
                f"No Ollama server at {self.host}. Start it with `ollama serve`."
            ) from exc
        except httpx.HTTPStatusError as exc:
            raise LLMError(
                f"Ollama returned {exc.response.status_code}: {exc.response.text[:200]}"
            ) from exc
        except httpx.TimeoutException as exc:
            raise LLMError(f"Ollama timed out after {self.timeout}s.") from exc
        except Exception as exc:
            raise LLMError(f"Ollama request failed: {type(exc).__name__}: {exc}") from exc

        latency_ms = (time.perf_counter() - started) * 1000.0
        content = (body.get("message") or {}).get("content", "")
        if not content:
            raise LLMOutputError("Ollama returned no message content.")

        try:
            proposed = ProposedAction.model_validate_json(content)
        except Exception:
            # Smaller local models sometimes wrap JSON in prose despite the
            # schema. One salvage attempt is worth it; a second would be
            # guessing at the model's intent.
            proposed = self._salvage(content)

        return LLMResult(
            proposal=proposed.to_proposal(),
            model=self.model,
            input_tokens=int(body.get("prompt_eval_count") or 0),
            output_tokens=int(body.get("eval_count") or 0),
            latency_ms=latency_ms,
            raw_stop_reason=body.get("done_reason"),
        )

    @staticmethod
    def _salvage(content: str) -> ProposedAction:
        start, end = content.find("{"), content.rfind("}")
        if start != -1 and end > start:
            try:
                return ProposedAction.model_validate(json.loads(content[start : end + 1]))
            except Exception:
                pass
        raise LLMOutputError(
            "Ollama response did not satisfy the action schema and could not be salvaged."
        )

    def config(self) -> dict[str, Any]:
        return {
            "adapter": self.name,
            "model": self.model,
            "host": self.host,
            "num_ctx": self.num_ctx,
        }


def unavailable_proposal(reason: str) -> ActionProposal:
    """A proposal representing "no backend could answer"."""
    return ActionProposal(action=ActionType.ABORT, reasoning=reason)
