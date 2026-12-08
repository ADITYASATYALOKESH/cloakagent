"""Tests for the Anthropic adapter, using an injected fake client.

No credentials and no network. A fake client that mimics the SDK's response
shape verifies the things that actually break in production: whether the request
is constructed correctly, and whether the response is interpreted correctly when
it is not the happy path.

These are the cases a live smoke test is least likely to cover, because a live
run mostly produces successful responses.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from cloakagent.core.errors import LLMError
from cloakagent.core.types import ActionType, ManifestElement, SanitizedContext
from cloakagent.llm.anthropic import DEFAULT_MODEL, AnthropicAdapter
from cloakagent.llm.base import ProposedAction

# --------------------------------------------------------------------------- #
# Fakes shaped like the SDK
# --------------------------------------------------------------------------- #


class _Block:
    def __init__(self, type_: str, text: str = "", thinking: str = "") -> None:
        self.type = type_
        self.text = text
        self.thinking = thinking


class _Usage:
    def __init__(
        self, input_tokens: int = 1000, output_tokens: int = 120, cache_read: int = 0
    ) -> None:
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.cache_read_input_tokens = cache_read


class _StopDetails:
    def __init__(self, category: str | None) -> None:
        self.type = "refusal"
        self.category = category
        self.explanation = "declined"


class _Response:
    def __init__(
        self,
        *,
        content: list[_Block] | None = None,
        stop_reason: str = "end_turn",
        usage: _Usage | None = None,
        model: str = DEFAULT_MODEL,
        stop_details: _StopDetails | None = None,
    ) -> None:
        self.content = content or []
        self.stop_reason = stop_reason
        self.usage = usage or _Usage()
        self.model = model
        self.stop_details = stop_details


class _Messages:
    def __init__(self, response: Any = None, raises: Exception | None = None) -> None:
        self._response = response
        self._raises = raises
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if self._raises is not None:
            raise self._raises
        return self._response


class _Client:
    def __init__(self, response: Any = None, raises: Exception | None = None) -> None:
        self.messages = _Messages(response, raises)


def _ok_response(**overrides: Any) -> _Response:
    action = {
        "action": "click",
        "ref": "e7",
        "value": None,
        "url": None,
        "reasoning": "The upload button advances the task.",
        "missing_context": False,
    }
    action.update(overrides)
    return _Response(content=[_Block("text", json.dumps(action))])


def _context() -> SanitizedContext:
    return SanitizedContext(
        task="upload my project report",
        step=1,
        url_host="portal.test",
        page_title="Submit report",
        elements=[
            ManifestElement(ref="e7", role="button", name="Upload project report"),
        ],
        available_placeholders=["[PASSWORD_1]"],
    )


# --------------------------------------------------------------------------- #
# Request construction
# --------------------------------------------------------------------------- #


class TestRequestShape:
    def _sent(self, **adapter_kw: Any) -> dict[str, Any]:
        client = _Client(_ok_response())
        AnthropicAdapter(client=client, **adapter_kw).propose(_context())
        return client.messages.calls[0]

    def test_defaults_to_opus_5(self) -> None:
        assert self._sent()["model"] == "claude-opus-5"

    def test_sends_no_sampling_parameters(self) -> None:
        """temperature / top_p / top_k are rejected on this model family.

        Sending any of them is a 400, so their absence is a correctness
        requirement rather than a style preference.
        """
        sent = self._sent()
        for forbidden in ("temperature", "top_p", "top_k"):
            assert forbidden not in sent, f"{forbidden} must not be sent"

    def test_does_not_send_a_thinking_budget(self) -> None:
        """budget_tokens is removed on this model family and 400s if sent."""
        sent = self._sent()
        assert "budget_tokens" not in json.dumps(sent, default=str)

    def test_max_tokens_leaves_room_for_thinking(self) -> None:
        """Thinking is on by default and max_tokens bounds thinking + text.

        A budget sized for the JSON alone would truncate mid-thought and surface
        as a parse failure rather than as the budget problem it is.
        """
        assert self._sent()["max_tokens"] >= 4096

    def test_system_prompt_is_cacheable(self) -> None:
        """The system prompt is byte-identical on every step, so it is the
        natural cache prefix.
        """
        system = self._sent()["system"]
        assert isinstance(system, list)
        assert system[0]["cache_control"] == {"type": "ephemeral"}

    def test_output_is_schema_constrained(self) -> None:
        """A malformed proposal stops being a case the loop has to handle."""
        output_config = self._sent()["output_config"]
        assert output_config["format"]["type"] == "json_schema"
        schema = output_config["format"]["schema"]
        assert schema["additionalProperties"] is False
        assert set(schema["required"]) == {
            "action", "ref", "value", "url", "reasoning", "missing_context"
        }

    def test_effort_is_sent_and_configurable(self) -> None:
        assert self._sent()["output_config"]["effort"] == "medium"
        assert self._sent(effort="low")["output_config"]["effort"] == "low"

    def test_payload_is_exactly_the_rendered_context(self) -> None:
        """What the boundary scanned must be what is transmitted."""
        client = _Client(_ok_response())
        context = _context()
        AnthropicAdapter(client=client).propose(context)
        sent = client.messages.calls[0]
        assert sent["messages"] == [{"role": "user", "content": context.render()}]

    def test_request_carries_no_raw_perception(self) -> None:
        client = _Client(_ok_response())
        AnthropicAdapter(client=client).propose(_context())
        body = json.dumps(client.messages.calls[0], default=str)
        for leaked in ("dom_text", "screenshot", "a11y_tree"):
            assert leaked not in body


# --------------------------------------------------------------------------- #
# Response interpretation
# --------------------------------------------------------------------------- #


class TestResponseHandling:
    def test_parses_a_proposal(self) -> None:
        result = AnthropicAdapter(client=_Client(_ok_response())).propose(_context())
        assert result.proposal.action is ActionType.CLICK
        assert result.proposal.ref == "e7"
        assert not result.refused

    def test_finds_text_after_a_thinking_block(self) -> None:
        """With thinking enabled the first block is not the answer.

        Indexing content[0] would read a thinking block and fail to parse, so
        the adapter must search by type rather than position.
        """
        action = json.dumps(
            {
                "action": "done", "ref": None, "value": None, "url": None,
                "reasoning": "ok", "missing_context": False,
            }
        )
        response = _Response(
            content=[_Block("thinking", thinking="deliberating"), _Block("text", action)]
        )
        result = AnthropicAdapter(client=_Client(response)).propose(_context())
        assert result.proposal.action is ActionType.DONE

    def test_records_usage_for_the_metrics(self) -> None:
        response = _ok_response()
        response.usage = _Usage(input_tokens=2222, output_tokens=333, cache_read=1800)
        result = AnthropicAdapter(client=_Client(response)).propose(_context())
        assert result.input_tokens == 2222
        assert result.output_tokens == 333
        assert result.cached_tokens == 1800
        assert result.latency_ms >= 0

    def test_refusal_is_checked_before_content(self) -> None:
        """A declined request returns HTTP 200 with possibly-empty content.

        Reading content first would raise on a case that is not an error.
        """
        response = _Response(
            content=[], stop_reason="refusal", stop_details=_StopDetails("cyber")
        )
        result = AnthropicAdapter(client=_Client(response)).propose(_context())
        assert result.refused
        assert result.proposal.action is ActionType.ABORT
        assert "cyber" in result.proposal.reasoning

    def test_refusal_without_details_still_handled(self) -> None:
        response = _Response(content=[], stop_reason="refusal", stop_details=None)
        result = AnthropicAdapter(client=_Client(response)).propose(_context())
        assert result.refused
        assert "unspecified" in result.proposal.reasoning

    def test_max_tokens_is_reported_as_a_budget_problem(self) -> None:
        """Not as a parse failure, which is what it would look like otherwise."""
        response = _Response(content=[_Block("text", '{"action":')], stop_reason="max_tokens")
        with pytest.raises(LLMError) as exc:
            AnthropicAdapter(client=_Client(response)).propose(_context())
        assert "max_tokens" in str(exc.value) or "token cap" in str(exc.value)

    def test_empty_content_raises_with_the_stop_reason(self) -> None:
        response = _Response(content=[], stop_reason="end_turn")
        with pytest.raises(LLMError) as exc:
            AnthropicAdapter(client=_Client(response)).propose(_context())
        assert "end_turn" in str(exc.value)

    def test_unparseable_json_raises_a_schema_error(self) -> None:
        response = _Response(content=[_Block("text", "not json at all")])
        with pytest.raises(LLMError) as exc:
            AnthropicAdapter(client=_Client(response)).propose(_context())
        assert "schema" in str(exc.value).lower()

    def test_unknown_action_verb_is_rejected(self) -> None:
        """The enum is the contract; an invented verb must not reach the executor."""
        response = _ok_response(action="frobnicate")
        with pytest.raises(LLMError):
            AnthropicAdapter(client=_Client(response)).propose(_context())

    def test_extra_field_is_rejected(self) -> None:
        """extra="forbid" keeps the wire format from drifting silently."""
        response = _Response(
            content=[
                _Block(
                    "text",
                    json.dumps(
                        {
                            "action": "click", "ref": "e7", "value": None,
                            "url": None, "reasoning": "ok", "missing_context": False,
                            "surprise": 1,
                        }
                    ),
                )
            ]
        )
        with pytest.raises(LLMError):
            AnthropicAdapter(client=_Client(response)).propose(_context())

    def test_placeholder_values_survive_verbatim(self) -> None:
        """The placeholder must arrive intact or the vault cannot resolve it."""
        response = _ok_response(action="type", ref="e2", value="[PASSWORD_1]")
        result = AnthropicAdapter(client=_Client(response)).propose(_context())
        assert result.proposal.value == "[PASSWORD_1]"


# --------------------------------------------------------------------------- #
# Error translation
# --------------------------------------------------------------------------- #


class TestErrorTranslation:
    """Each SDK error maps to an actionable message.

    Collapsing these would lose the distinction between a retryable failure and
    a configuration mistake, which is exactly what the caller needs.
    """

    def _raise(self, exc: Exception) -> str:
        adapter = AnthropicAdapter(client=_Client(raises=exc))
        with pytest.raises(LLMError) as caught:
            adapter.propose(_context())
        return str(caught.value)

    def test_authentication_error_names_the_fix(self) -> None:
        anthropic = pytest.importorskip("anthropic")
        message = self._raise(
            anthropic.AuthenticationError(
                "bad key", response=_FakeHTTP(401), body=None
            )
        )
        assert "ANTHROPIC_API_KEY" in message

    def test_not_found_names_the_model(self) -> None:
        anthropic = pytest.importorskip("anthropic")
        message = self._raise(
            anthropic.NotFoundError("nope", response=_FakeHTTP(404), body=None)
        )
        assert DEFAULT_MODEL in message

    def test_connection_error_mentions_network(self) -> None:
        anthropic = pytest.importorskip("anthropic")
        message = self._raise(anthropic.APIConnectionError(request=None))  # type: ignore[arg-type]
        assert "network" in message.lower()

    def test_unknown_exception_still_becomes_an_llm_error(self) -> None:
        assert "RuntimeError" in self._raise(RuntimeError("something odd"))


class _FakeHTTP:
    """Minimal stand-in for an httpx response on SDK error construction."""

    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        self.headers: dict[str, str] = {}
        self.request = None


# --------------------------------------------------------------------------- #
# Schema sanity
# --------------------------------------------------------------------------- #


class TestWireSchema:
    def test_schema_has_no_defaults_that_would_drop_required_fields(self) -> None:
        """A Pydantic default would remove the field from `required`.

        That silently weakens the constraint which makes a malformed proposal
        impossible, so every field must be required and explicitly nullable.
        """
        schema = ProposedAction.json_schema()
        assert set(schema["required"]) == set(schema["properties"])

    def test_action_enum_is_closed(self) -> None:
        schema = ProposedAction.json_schema()
        defs = schema.get("$defs", {})
        action_enum = next(
            (d["enum"] for d in defs.values() if "enum" in d), None
        )
        assert action_enum is not None
        assert set(action_enum) == {a.value for a in ActionType}

    def test_schema_is_stable_across_calls(self) -> None:
        """The reported schema hash is only meaningful if generation is stable."""
        assert ProposedAction.json_schema() == ProposedAction.json_schema()
