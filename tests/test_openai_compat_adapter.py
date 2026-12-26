"""Tests for the OpenAI-compatible adapter (Groq, Gemini, OpenAI, custom) and config store."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cloakagent.core.errors import LLMError, LLMOutputError
from cloakagent.core.types import (
    ActionType,
    ManifestElement,
    MinimizationStrategy,
    SanitizedContext,
)
from cloakagent.llm import SUPPORTED_BACKENDS, build_adapter
from cloakagent.llm.openai_compat import PROVIDER_PRESETS, OpenAICompatAdapter


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        body: dict[str, Any] | None = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._body = body
        self.text = text or (json.dumps(body) if body is not None else "")
        self.headers = headers or {}

    def json(self) -> Any:
        if self._body is None:
            raise ValueError("not json")
        return self._body


class _FakeClient:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def post(self, url: str, *, headers: dict[str, str], json: dict[str, Any], timeout: float) -> _FakeResponse:
        self.calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        return self.responses.pop(0)


def _sample_context() -> SanitizedContext:
    return SanitizedContext(
        task="Sign in with my saved password",
        step=1,
        url_host="portal.example.edu",
        page_title="Login",
        elements=[
            ManifestElement(
                ref="e1",
                role="textbox",
                name="Password",
                input_type="password",
                structurally_sensitive=True,
                cloaked=True,
            ),
            ManifestElement(ref="e2", role="button", name="Sign in", cloaked=True),
        ],
        available_placeholders=["[PASSWORD_1]"],
        strategy=MinimizationStrategy.TASK_RELEVANT_TEXT,
    )


def _ok_body(payload: dict[str, Any], model: str = "llama-3.3-70b-versatile") -> dict[str, Any]:
    return {
        "model": model,
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(payload)},
            }
        ],
        "usage": {"prompt_tokens": 120, "completion_tokens": 35},
    }


def test_supported_backends_and_presets() -> None:
    for name in ("groq", "gemini", "openai", "openai_compat"):
        assert name in SUPPORTED_BACKENDS
        assert name in PROVIDER_PRESETS
    adapter = build_adapter("groq", api_key="gsk_test")
    assert isinstance(adapter, OpenAICompatAdapter)
    assert adapter.name == "groq"
    assert "api.groq.com" in adapter.base_url

    gemini = build_adapter("gemini", api_key="AIza_test")
    assert isinstance(gemini, OpenAICompatAdapter)
    assert "generativelanguage.googleapis.com" in gemini.base_url


def test_groq_propose_uses_json_object_and_parses_action() -> None:
    action_json = {
        "action": "type",
        "ref": "e1",
        "value": "[PASSWORD_1]",
        "url": None,
        "reasoning": "Enter the protected password placeholder.",
        "missing_context": False,
    }
    client = _FakeClient([_FakeResponse(200, _ok_body(action_json))])
    adapter = OpenAICompatAdapter(provider="groq", api_key="gsk_test", client=client)

    result = adapter.propose(_sample_context())
    assert result.proposal.action is ActionType.TYPE
    assert result.proposal.ref == "e1"
    assert result.proposal.value == "[PASSWORD_1]"
    assert result.input_tokens == 120
    assert result.output_tokens == 35

    sent = client.calls[0]
    assert sent["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert sent["headers"]["Authorization"] == "Bearer gsk_test"
    assert sent["json"]["response_format"] == {"type": "json_object"}


def test_gemini_falls_back_from_json_schema_on_400() -> None:
    action_json = {
        "action": "click",
        "ref": "e2",
        "value": None,
        "url": None,
        "reasoning": "Click Sign in.",
        "missing_context": False,
    }
    client = _FakeClient(
        [
            _FakeResponse(400, {"error": {"message": "json_schema not supported"}}),
            _FakeResponse(200, _ok_body(action_json, model="gemini-2.5-flash")),
        ]
    )
    adapter = OpenAICompatAdapter(provider="gemini", api_key="AIza_test", client=client)
    result = adapter.propose(_sample_context())
    assert result.proposal.action is ActionType.CLICK
    assert len(client.calls) == 2
    assert client.calls[0]["json"]["response_format"]["type"] == "json_schema"
    assert client.calls[1]["json"]["response_format"]["type"] == "json_object"


def test_salvages_think_block_and_fences() -> None:
    wrapped = (
        "<think>Let me pick e2.</think>\n```json\n"
        '{"action":"click","ref":"e2","value":null,"url":null,"reasoning":"Submit","missing_context":false}'
        "\n```"
    )
    body = {
        "model": "qwen/qwen3-32b",
        "choices": [{"finish_reason": "stop", "message": {"content": wrapped}}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 20},
    }
    client = _FakeClient([_FakeResponse(200, body)])
    adapter = OpenAICompatAdapter(provider="groq", api_key="gsk_test", client=client)
    res = adapter.propose(_sample_context())
    assert res.proposal.action is ActionType.CLICK
    assert res.proposal.ref == "e2"


def test_missing_api_key_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    adapter = OpenAICompatAdapter(provider="groq")
    with pytest.raises(LLMError, match="GROQ_API_KEY"):
        adapter.propose(_sample_context())


def test_error_translation_auth_and_rate_limit() -> None:
    auth_client = _FakeClient([_FakeResponse(401, {"error": {"message": "Invalid key"}})])
    with pytest.raises(LLMError, match="authentication failed"):
        OpenAICompatAdapter(provider="groq", api_key="bad", client=auth_client).propose(
            _sample_context()
        )

    rl_client = _FakeClient(
        [_FakeResponse(429, {"error": {"message": "Too many requests"}}, headers={"retry-after": "12"})]
    )
    with pytest.raises(LLMError, match="retry after 12s"):
        OpenAICompatAdapter(provider="groq", api_key="k", client=rl_client).propose(
            _sample_context()
        )


def test_invalid_schema_raises_output_error() -> None:
    client = _FakeClient([_FakeResponse(200, {"choices": [{"message": {"content": "hello"}}]})])
    with pytest.raises(LLMOutputError):
        OpenAICompatAdapter(provider="groq", api_key="k", client=client).propose(_sample_context())


def test_provider_config_store_encrypts_and_masks_keys(tmp_path, monkeypatch) -> None:
    from cloakagent.llm.settings import ProviderConfigStore

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    store = ProviderConfigStore(home=tmp_path, dotenv_paths=[])
    store.save_config(backend="groq", model="llama-3.1-8b-instant")
    store.set_api_key("groq", "gsk_super_secret_12345")

    # Disk file must never contain plaintext key.
    raw_disk = (tmp_path / "llm_keys.json").read_text(encoding="utf-8")
    assert "gsk_super_secret_12345" not in raw_disk

    # describe_providers must never leak the key.
    desc = store.describe_providers()
    serialized = json.dumps(desc)
    assert "gsk_super_secret_12345" not in serialized
    groq_info = next(p for p in desc["providers"] if p["name"] == "groq")
    assert groq_info["key_present"] is True
    assert groq_info["key_source"] == "store"
    assert groq_info["selected_model"] == "llama-3.1-8b-instant"

    # Env var takes precedence over stored key.
    monkeypatch.setenv("GROQ_API_KEY", "gsk_from_env")
    key, source = store.resolve_api_key("groq")
    assert key == "gsk_from_env"
    assert source == "env"

    assert store.delete_api_key("groq") is True


def test_openai_key_is_never_sent_to_a_custom_endpoint(tmp_path, monkeypatch) -> None:
    from cloakagent.llm.settings import ProviderConfigStore

    monkeypatch.setenv("OPENAI_API_KEY", "fake-openai-key")
    monkeypatch.delenv("OPENAI_COMPAT_API_KEY", raising=False)
    store = ProviderConfigStore(home=tmp_path, dotenv_paths=[])
    store.save_config(backend="openai_compat", model="m", base_url="https://third-party.example/v1")

    def key_sent(backend: str) -> str | None:
        adapter = store.build_adapter(backend=backend)
        adapter._client = client = _FakeClient([_FakeResponse(401)])
        with pytest.raises(LLMError):
            adapter.propose(_sample_context())
        return client.calls[0]["headers"].get("Authorization")

    assert key_sent("openai_compat") is None
    # Control: the same key does go to OpenAI itself.
    assert key_sent("openai") == "Bearer fake-openai-key"

    store.set_api_key("openai_compat", "fake-third-party-key")
    assert key_sent("openai_compat") == "Bearer fake-third-party-key"

    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", "fake-compat-env-key")
    assert key_sent("openai_compat") == "Bearer fake-compat-env-key"
