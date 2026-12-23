"""A failed action must not carry a restored secret back to the model.

Playwright's errors quote the literal argument (`fill("<value>")`). That text
used to be forwarded as feedback, so a password typed into the wrong element
reached the model on the next step, and the re-scan could not see it because a
passphrase of ordinary words matches no detector.
"""

from __future__ import annotations

from urllib.parse import urlparse

import pytest

from cloakagent.core.agent import build_agent
from cloakagent.core.types import ActionProposal, ActionType, SensitiveCategory
from cloakagent.eval.fixtures import FixtureServer
from cloakagent.execute import executor as executor_mod
from cloakagent.execute.executor import safe_failure
from cloakagent.llm.mock import MockLLM
from cloakagent.policy.approval import AutoApprove
from cloakagent.policy.rules import Policy

# No pattern and low entropy: only an exact match can recognise it.
SECRET = "correct horse battery"


def _run_wrong_element(tmp_path, *, step_two: ActionProposal | None = None):
    """Type a protected value into a dropdown, which the browser refuses."""

    def respond(ctx):
        if ctx.step == 1:
            ref = next(e.ref for e in ctx.elements if e.role == "combobox")
            return ActionProposal(action=ActionType.TYPE, ref=ref, value="[PASSWORD_1]")
        return ActionProposal(action=ActionType.DONE)

    model = MockLLM(responder=respond)
    with FixtureServer() as server:
        url = server.url("/portal")
        agent = build_agent(
            adapter=model,
            policy=Policy(allowed_origins=[urlparse(url).netloc]),
            audit_path=tmp_path / "a.jsonl",
            approval=AutoApprove(),
            seed_values={SensitiveCategory.PASSWORD: SECRET},
        )
        try:
            agent.observer.navigate(url)
            result = agent.run("Submit the project report for the CS402 course")
        finally:
            agent.observer.close()
            agent.audit.close()
    return model, result, tmp_path


@pytest.mark.browser
class TestFailedActionFeedback:
    def test_secret_reaches_neither_model_nor_disk(self, tmp_path) -> None:
        model, result, out = _run_wrong_element(tmp_path)

        assert len(model.payloads) == 2, result.reason
        assert not any(SECRET in p for p in model.payloads)
        # The feedback is still useful: it names the right action.
        assert "action `select`" in model.payloads[1]
        written = [f for f in out.rglob("*") if f.is_file()]
        assert written
        assert not any(SECRET in f.read_text(encoding="utf-8") for f in written)
        # The vault did release the value, and the log says so.
        assert '"vault_resolve"' in (out / "a.jsonl").read_text(encoding="utf-8")

    def test_boundary_stops_it_if_the_message_regresses(self, tmp_path, monkeypatch) -> None:
        """Negative control: with the old raw message, the second barrier holds."""
        monkeypatch.setattr(executor_mod, "safe_failure", lambda exc: str(exc))
        model, result, _ = _run_wrong_element(tmp_path)

        assert len(model.payloads) == 1
        assert result.boundary_violations == 1
        assert not any(SECRET in p for p in model.payloads)


class TestSafeFailure:
    @pytest.mark.parametrize(
        "message",
        [
            f'Element is not an <input>, <textarea>\nCall log:\n - fill("{SECRET}")',
            f'Element is not a <select> element\n - selectOption("{SECRET}")',
            f'Timeout 30000ms exceeded.\n - fill("{SECRET}")',
            f'something new\n - fill("{SECRET}")',
        ],
    )
    def test_browser_text_is_never_quoted(self, message: str) -> None:
        said = safe_failure(RuntimeError(message))
        assert said
        assert SECRET not in said


class TestExactMatch:
    def test_only_user_supplied_values_of_useful_length_count(self) -> None:
        from cloakagent.privacy.vault import Vault

        vault = Vault()
        vault.store(SECRET, SensitiveCategory.PASSWORD, seeded=True)
        vault.store("1234", SensitiveCategory.OTP, seeded=True)
        vault.store("seen on a page", SensitiveCategory.PASSWORD)

        assert vault.seeded_values_in(f"x {SECRET} y") == ["PASSWORD"]
        assert vault.seeded_values_in("[PASSWORD_1] 1234 seen on a page") == []


ECHOES = {
    "plain": SECRET,
    "upper": SECRET.upper(),
    "lines": SECRET.replace(" ", "\n"),
    "nbsp": SECRET.replace(" ", "\u00a0"),
    "percent": SECRET.replace(" ", "%20"),
    "plus": SECRET.replace(" ", "+"),
}


class TestEchoedSecret:
    """A site may show a saved secret back. No form of it may leave."""

    @staticmethod
    def _vault():
        from cloakagent.privacy.vault import Vault

        vault = Vault()
        vault.store(SECRET, SensitiveCategory.PASSWORD, seeded=True)
        return vault

    @pytest.mark.parametrize("form", ECHOES)
    def test_every_form_is_replaced_and_refused(self, form: str) -> None:
        from cloakagent.privacy.cloak import Cloaker

        vault, text = self._vault(), f"Your password is {ECHOES[form]}. Thanks"
        assert Cloaker(vault).cloak_text(text, []) == "Your password is [PASSWORD_1]. Thanks"
        assert vault.seeded_values_in(text) == ["PASSWORD"]

    def test_special_characters_and_encoding(self) -> None:
        from urllib.parse import quote

        from cloakagent.privacy.vault import Vault

        vault = Vault()
        value = "p@ss+w/rd(1)"
        vault.store(value, SensitiveCategory.PASSWORD, seeded=True)
        assert vault.seeded_values_in(f"?p={quote(value, safe='')}&x=1") == ["PASSWORD"]
        assert vault.seeded_values_in(value) == ["PASSWORD"]
        assert vault.seeded_values_in("pass w rd 1") == []

    def test_overlapping_detection_leaves_no_fragment(self) -> None:
        from cloakagent.core.types import Detection
        from cloakagent.privacy.cloak import Cloaker

        text = f"key {SECRET}-suffix end"
        start = text.index("battery")
        end = text.index(" end")
        hit = Detection(
            category=SensitiveCategory.API_KEY, start=start, end=end,
            text=text[start:end], detector="t", confidence=0.9, source="dom", field="dom_text",
        )
        assert Cloaker(self._vault()).cloak_text(text, [hit]) == "key [PASSWORD_1] end"
