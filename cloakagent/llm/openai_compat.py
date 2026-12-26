"""OpenAI-compatible reasoning adapter (Groq, Gemini, OpenAI, custom endpoints).

Many hosted LLM APIs -- Groq, Google Gemini's OpenAI-compatible endpoint,
OpenAI itself, OpenRouter, DeepSeek, Together, vLLM, and LM Studio -- share the
same `/chat/completions` wire protocol. Supporting all of them through one
small adapter over `httpx` keeps dependencies minimal and preserves the exact
`SanitizedContext` type boundary.

As with every other adapter, `propose()` accepts `SanitizedContext` and nothing
else. Callers must clear `PrivacyBoundary` before calling it.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Any

from cloakagent.core.errors import LLMError, LLMOutputError
from cloakagent.core.types import SanitizedContext
from cloakagent.llm.base import SYSTEM_PROMPT, LLMResult, ProposedAction


@dataclass(frozen=True)
class ProviderPreset:
    """Default connection settings for an OpenAI-compatible backend."""

    name: str
    label: str
    base_url: str
    default_model: str
    env_vars: tuple[str, ...]
    models: tuple[str, ...]
    supports_json_schema: bool = True
    requires_api_key: bool = True
    api_key_hint: str = ""


PROVIDER_PRESETS: dict[str, ProviderPreset] = {
    "groq": ProviderPreset(
        name="groq",
        label="Groq",
        base_url="https://api.groq.com/openai/v1",
        default_model="llama-3.3-70b-versatile",
        env_vars=("GROQ_API_KEY",),
        models=(
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b",
            "qwen/qwen3-32b",
            "meta-llama/llama-4-scout-17b-16e-instruct",
        ),
        supports_json_schema=False,  # Use json_object + schema prompt for broad model support
        api_key_hint="gsk_... (from console.groq.com)",
    ),
    "gemini": ProviderPreset(
        name="gemini",
        label="Google Gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        default_model="gemini-2.5-flash",
        env_vars=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        models=(
            "gemini-2.5-flash",
            "gemini-2.5-pro",
            "gemini-2.0-flash",
            "gemini-2.5-flash-lite",
        ),
        supports_json_schema=True,
        api_key_hint="AIza... (from aistudio.google.com)",
    ),
    "openai": ProviderPreset(
        name="openai",
        label="OpenAI",
        base_url="https://api.openai.com/v1",
        default_model="gpt-4o-mini",
        env_vars=("OPENAI_API_KEY",),
        models=("gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"),
        supports_json_schema=True,
        api_key_hint="sk-... (from platform.openai.com)",
    ),
    "openai_compat": ProviderPreset(
        name="openai_compat",
        label="Custom OpenAI-Compatible",
        base_url="",
        default_model="",
        # Not OPENAI_API_KEY: this preset points at someone else's server.
        env_vars=("OPENAI_COMPAT_API_KEY",),
        models=(),
        supports_json_schema=False,
        requires_api_key=False,
        api_key_hint="Optional API key for OpenRouter / DeepSeek / LM Studio / vLLM",
    ),
}


def _strict_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Ensure `additionalProperties: false` on object nodes for strict APIs."""
    out = dict(schema)
    if out.get("type") == "object" and "properties" in out:
        out["additionalProperties"] = False
        props = out["properties"]
        if isinstance(props, dict):
            out["properties"] = {
                k: _strict_schema(v) if isinstance(v, dict) else v
                for k, v in props.items()
            }
            out["required"] = list(props.keys())
    return out


def _schema_instruction() -> str:
    schema_text = json.dumps(ProposedAction.json_schema(), indent=2)
    return (
        "\n\nRespond ONLY with a single valid JSON object matching this exact schema "
        "(no markdown fences, no prose outside the JSON):\n"
        f"{schema_text}"
    )


class OpenAICompatAdapter:
    """Reasoning backed by any OpenAI-compatible `/chat/completions` API."""

    def __init__(
        self,
        *,
        provider: str = "groq",
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        system_prompt: str = SYSTEM_PROMPT,
        timeout: float = 60.0,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        client: Any | None = None,
        supports_json_schema: bool | None = None,
    ) -> None:
        preset = PROVIDER_PRESETS.get(provider)
        self.name = provider
        self.label = preset.label if preset else provider
        self.base_url = (base_url or (preset.base_url if preset else "")).rstrip("/")
        self.model = model or (preset.default_model if preset else "")
        self.system_prompt = system_prompt
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens
        self._preset = preset
        self._client = client
        self._supports_json_schema = (
            supports_json_schema
            if supports_json_schema is not None
            else (preset.supports_json_schema if preset else False)
        )

        if api_key is not None:
            self._api_key = api_key
        else:
            self._api_key = self._resolve_env_key(preset)

    @staticmethod
    def _resolve_env_key(preset: ProviderPreset | None) -> str:
        if preset is None:
            return ""
        for var in preset.env_vars:
            val = os.environ.get(var, "").strip()
            if val:
                return val
        return ""

    # -- reasoning --------------------------------------------------------- #

    def propose(self, context: SanitizedContext) -> LLMResult:
        """Ask the provider for the next action given a `SanitizedContext`."""
        if not self.base_url:
            raise LLMError(
                f"No base URL configured for provider {self.name!r}. "
                "Set it in Settings or pass base_url."
            )
        if not self.model:
            raise LLMError(
                f"No model configured for provider {self.name!r}. "
                "Pick a model in Settings or pass model."
            )
        requires_key = self._preset.requires_api_key if self._preset else False
        if requires_key and not self._api_key:
            env_hint = (
                " or ".join(self._preset.env_vars) if self._preset else "API key"
            )
            raise LLMError(
                f"No API key configured for {self.label}. "
                f"Set {env_hint}, or save it in Settings / `cloakagent config`."
            )

        payload = context.render()
        started = time.perf_counter()
        use_json_schema = self._supports_json_schema

        try:
            body = self._request(payload, use_json_schema=use_json_schema)
        except LLMError as exc:
            # Some providers/models reject `json_schema` mode with HTTP 400.
            # Retry once in `json_object` mode with the schema in the prompt.
            if use_json_schema and "HTTP 400" in str(exc):
                body = self._request(payload, use_json_schema=False)
            else:
                raise

        latency_ms = (time.perf_counter() - started) * 1000.0
        return self._interpret(body, latency_ms)

    def _build_body(self, payload: str, *, use_json_schema: bool) -> dict[str, Any]:
        sys_prompt = (
            self.system_prompt
            if use_json_schema
            else self.system_prompt + _schema_instruction()
        )
        body: dict[str, Any] = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": payload},
            ],
        }
        if use_json_schema:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "ProposedAction",
                    "strict": True,
                    "schema": _strict_schema(ProposedAction.json_schema()),
                },
            }
        else:
            body["response_format"] = {"type": "json_object"}
        return body

    def _request(self, payload: str, *, use_json_schema: bool) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        url = f"{self.base_url}/chat/completions"
        req_body = self._build_body(payload, use_json_schema=use_json_schema)

        try:
            if self._client is not None:
                response = self._client.post(
                    url, headers=headers, json=req_body, timeout=self.timeout
                )
            else:
                import httpx

                response = httpx.post(
                    url, headers=headers, json=req_body, timeout=self.timeout
                )
        except Exception as exc:
            raise self._translate_transport(exc) from exc

        status = getattr(response, "status_code", 200)
        if status >= 400:
            raise self._translate_status(status, response)

        try:
            data = response.json()
        except Exception as exc:
            raise LLMOutputError(
                f"{self.label} returned non-JSON response ({type(exc).__name__})."
            ) from exc
        if not isinstance(data, dict):
            raise LLMOutputError(f"{self.label} returned an unexpected JSON shape.")
        return data

    # -- response handling ------------------------------------------------- #

    def _interpret(self, body: dict[str, Any], latency_ms: float) -> LLMResult:
        choices = body.get("choices") or []
        if not choices or not isinstance(choices, list):
            raise LLMOutputError(f"{self.label} returned no choices.")

        choice = choices[0] or {}
        message = choice.get("message") or {}
        finish_reason = choice.get("finish_reason")
        content = self._extract_content(message.get("content"))
        usage = body.get("usage") or {}

        # Refusal check (some OpenAI-compatible APIs emit `message.refusal`).
        refusal = message.get("refusal")
        if refusal:
            from cloakagent.core.types import ActionProposal, ActionType

            return LLMResult(
                proposal=ActionProposal(
                    action=ActionType.ABORT,
                    reasoning=f"The model declined this request: {str(refusal)[:200]}",
                ),
                model=str(body.get("model") or self.model),
                input_tokens=int(usage.get("prompt_tokens") or 0),
                output_tokens=int(usage.get("completion_tokens") or 0),
                latency_ms=latency_ms,
                refused=True,
                raw_stop_reason=str(finish_reason) if finish_reason else "refusal",
            )

        if not content:
            raise LLMOutputError(
                f"{self.label} returned empty content (finish_reason={finish_reason!r})."
            )

        proposed = self._parse_proposal(content)
        prompt_details = usage.get("prompt_tokens_details") or {}
        return LLMResult(
            proposal=proposed.to_proposal(),
            model=str(body.get("model") or self.model),
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            cached_tokens=int(prompt_details.get("cached_tokens") or 0),
            latency_ms=latency_ms,
            raw_stop_reason=str(finish_reason) if finish_reason else None,
        )

    @staticmethod
    def _extract_content(raw: Any) -> str:
        if isinstance(raw, str):
            return raw.strip()
        if isinstance(raw, list):
            parts = []
            for item in raw:
                if isinstance(item, dict) and item.get("type") == "text":
                    parts.append(str(item.get("text") or ""))
            return "".join(parts).strip()
        return ""

    def _parse_proposal(self, content: str) -> ProposedAction:
        # Strip optional `<think>...</think>` blocks emitted by reasoning models (e.g. Qwen3).
        cleaned = content.strip()
        if "<think>" in cleaned and "</think>" in cleaned:
            cleaned = cleaned.split("</think>", 1)[1].strip()
        # Strip markdown fences if a model ignored the no-fences instruction.
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if len(lines) >= 3 and lines[-1].strip().startswith("```"):
                cleaned = "\n".join(lines[1:-1]).strip()

        try:
            return ProposedAction.model_validate_json(cleaned)
        except Exception:
            start, end = cleaned.find("{"), cleaned.rfind("}")
            if start != -1 and end > start:
                try:
                    return ProposedAction.model_validate(
                        json.loads(cleaned[start : end + 1])
                    )
                except Exception:
                    pass
        raise LLMOutputError(
            f"{self.label} response did not satisfy the action schema."
        )

    # -- errors ------------------------------------------------------------ #

    def _translate_transport(self, exc: Exception) -> LLMError:
        name = type(exc).__name__
        if "Timeout" in name:
            return LLMError(f"{self.label} timed out after {self.timeout}s.")
        if "Connect" in name:
            return LLMError(
                f"Could not reach {self.label} ({self.base_url}). Check connectivity."
            )
        return LLMError(f"{self.label} request failed: {name}: {exc}")

    def _translate_status(self, status: int, response: Any) -> LLMError:
        detail = ""
        try:
            text = str(getattr(response, "text", "") or "")
            parsed = json.loads(text) if text else {}
            err = parsed.get("error")
            if isinstance(err, dict):
                detail = str(err.get("message") or "")
            elif isinstance(err, str):
                detail = err
            else:
                detail = text
        except Exception:
            detail = str(getattr(response, "text", "") or "")
        detail = detail.strip().replace("\n", " ")[:240]

        if status in (401, 403):
            return LLMError(
                f"{self.label} authentication failed (HTTP {status}). "
                "Check your API key in Settings or environment variables."
            )
        if status == 404:
            suffix = f" ({detail})" if detail else ""
            return LLMError(
                f"{self.label} model {self.model!r} was not found (HTTP 404){suffix}."
            )
        if status == 429:
            headers = getattr(response, "headers", None) or {}
            retry_after = headers.get("retry-after", "unknown")
            return LLMError(
                f"{self.label} rate limited (HTTP 429); retry after {retry_after}s. {detail}"
            )
        return LLMError(f"{self.label} returned HTTP {status}: {detail}")

    def config(self) -> dict[str, Any]:
        schema = json.dumps(ProposedAction.json_schema(), sort_keys=True)
        return {
            "adapter": self.name,
            "model": self.model,
            "base_url": self.base_url,
            "temperature": self.temperature,
            "schema_sha256": hashlib.sha256(schema.encode()).hexdigest()[:16],
        }
