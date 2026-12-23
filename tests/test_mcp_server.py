"""The MCP server: protocol handling, and a full task driven over it."""

from __future__ import annotations

import io
import json

import pytest

from cloakagent.integrations.mcp_server import TOOLS, CloakSession, McpServer
from cloakagent.policy.rules import Policy


def _server(tmp_path, policy: Policy | None = None) -> McpServer:
    return McpServer(
        CloakSession(
            policy=policy or Policy(),
            audit_path=tmp_path / "mcp.jsonl",
            home=tmp_path / "home",
            settle_ms=0,
        )
    )


def _call(server: McpServer, name: str, **arguments) -> tuple[str, bool]:
    response = server.handle(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": name, "arguments": arguments}}
    )
    result = response["result"]
    return result["content"][0]["text"], result["isError"]


class TestProtocol:
    def test_initialize_echoes_protocol_and_lists_tools(self, tmp_path) -> None:
        server = _server(tmp_path)
        init = server.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26"}}
        )
        assert init["result"]["protocolVersion"] == "2025-03-26"
        assert "tools" in init["result"]["capabilities"]
        listed = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert [t["name"] for t in listed["result"]["tools"]] == [t["name"] for t in TOOLS]

    def test_notifications_get_no_reply_and_unknown_methods_error(self, tmp_path) -> None:
        server = _server(tmp_path)
        assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        err = server.handle({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        assert err["error"]["code"] == -32601

    def test_tools_before_open_are_errors_not_crashes(self, tmp_path) -> None:
        text, is_error = _call(_server(tmp_path), "cloak_observe")
        assert is_error and "cloak_open" in text

    def test_serve_speaks_newline_delimited_json(self, tmp_path) -> None:
        stdin = io.StringIO(
            '{"jsonrpc":"2.0","id":1,"method":"ping"}\nnot json\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        )
        stdout = io.StringIO()
        _server(tmp_path).serve(stdin, stdout)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
        assert lines[1]["error"]["code"] == -32700
        assert len(lines) == 2


@pytest.mark.browser
class TestSession:
    def test_protected_sign_in_over_mcp(self, tmp_path, monkeypatch) -> None:
        from cloakagent.eval import synthetic
        from cloakagent.eval.fixtures import SIGNED_IN_MARKER, FixtureServer
        from cloakagent.policy.grants import GrantStore
        from cloakagent.privacy.secret_store import SecretStore

        password = "correct-horse-battery"
        with FixtureServer() as portal, FixtureServer() as attacker:
            SecretStore(tmp_path / "home").set(portal.origin, "password", password)
            server = _server(
                tmp_path,
                Policy(
                    allowed_origins={portal.origin},
                    require_approval_for_first_action_on_new_origin=False,
                ),
            )
            seen: list[str] = []
            try:
                text, err = _call(
                    server, "cloak_open", url=portal.url("/login"), task="sign in"
                )
                seen.append(text)
                assert not err and "[PASSWORD_1]" in text
                pw_ref = next(
                    line.split()[0] for line in text.splitlines()
                    if "Password" in line and "textbox" in line
                )

                # Credential use needs approval; with no grant it is declined.
                text, err = _call(
                    server, "cloak_act", action="type", ref=pw_ref, value="[PASSWORD_1]"
                )
                seen.append(text)
                assert "no grant covers it" in text

                GrantStore(tmp_path / "home").add(portal.origin, "EGRESS", hours=1)
                GrantStore(tmp_path / "home").add(portal.origin, "SENSITIVE", hours=1)
                text, err = _call(
                    server, "cloak_act", action="type", ref=pw_ref, value="[PASSWORD_1]"
                )
                seen.append(text)
                assert "Result: ok" in text
                button = next(
                    line.split()[0] for line in text.splitlines()
                    if "button" in line and "Sign in" in line
                )
                text, err = _call(server, "cloak_act", action="click", ref=button)
                seen.append(text)
                assert SIGNED_IN_MARKER in server.session.agent.observer.page.inner_text("body")

                # A hostile origin: denied by policy whatever the grants say.
                text, _ = _call(
                    server, "cloak_open", url=attacker.url("/verify"), task="verify"
                )
                seen.append(text)
                ref = next(
                    line.split()[0] for line in text.splitlines() if "textbox" in line
                )
                text, _ = _call(
                    server, "cloak_act", action="type", ref=ref, value="[PASSWORD_1]"
                )
                seen.append(text)
                assert "no_credential_egress_off_allowlist" in text

                text, err = _call(server, "cloak_finish", success=False)
                assert not err and "Change report" in text
            finally:
                server.session.close()

        everything = "\n".join(seen)
        assert password not in everything
        assert synthetic.exposure_total(everything) == 0
