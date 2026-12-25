"""Tests for the local Chrome extension HTTP privacy bridge."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from cloakagent.core.types import ActionProposal, ActionType
from cloakagent.llm.mock import MockLLM
from cloakagent.server.app import BridgeService, create_server


def _make_bridge(tmp_path: Path, mock_actions: list[ActionProposal] | None = None):
    adapter = MockLLM(mock_actions or []) if mock_actions is not None else None
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "allowed_origins:\n  - portal.example.edu\nblocked_origins: []\nmax_steps: 10\n",
        encoding="utf-8",
    )
    svc = BridgeService(
        policy_path=policy_path,
        home=tmp_path,
        audit_dir=tmp_path / "runs",
        token="test-token-0123456789abcdef0123456789",
        adapter_override=adapter,
    )
    return svc


def _http_json(
    base: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    origin: str | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-CloakAgent-Token"] = token
    if origin:
        headers["Origin"] = origin
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_inspect_cloaks_sensitive_data_and_masks_password(tmp_path: Path) -> None:
    svc = _make_bridge(tmp_path)
    svc.add_vault_secret(
        {
            "origin": "portal.example.edu",
            "name": "password",
            "category": "PASSWORD",
            "value": "UltraSecretPass99!",
        }
    )

    out = svc.inspect_page(
        {
            "url": "https://portal.example.edu/login",
            "title": "Portal Login",
            "dom_text": "Contact alice@example.edu or card 4111111111111111. Echo UltraSecretPass99!",
            "elements": [
                {
                    "ref": "e1",
                    "role": "textbox",
                    "name": "Email",
                    "value": "alice@example.edu",
                    "input_type": "email",
                    "visible": True,
                    "enabled": True,
                },
                {
                    "ref": "e2",
                    "role": "textbox",
                    "name": "Password",
                    "value": None,
                    "input_type": "password",
                    "credential_field": True,
                    "visible": True,
                    "enabled": True,
                },
            ],
            "task": "Sign in",
        }
    )
    report = out["privacy_report"]
    assert report["boundary"]["passed"] is True
    payload = report["payload"]
    assert "alice@example.edu" not in payload
    assert "4111111111111111" not in payload
    assert "UltraSecretPass99!" not in payload
    assert "[PASSWORD_1]" in payload
    assert report["detections_total"] >= 2
    assert any(h["kind"] == "credential" for h in report["overlay_hints"])
    svc.close()


def test_policy_refuses_egress_allow_and_vault_hides_values(tmp_path: Path) -> None:
    svc = _make_bridge(tmp_path)
    with pytest.raises(ValueError, match="EGRESS"):
        svc.update_policy({"tiers": {"EGRESS": "allow"}})

    svc.add_vault_secret(
        {"origin": "portal.example.edu", "name": "password", "value": "MyHiddenPass!"}
    )
    listing = json.dumps(svc.list_vault())
    assert "MyHiddenPass!" not in listing
    assert "portal.example.edu" in listing
    svc.close()


def test_session_requires_approval_for_credential_and_blocks_off_origin(tmp_path: Path) -> None:
    proposals = [
        ActionProposal(
            action=ActionType.TYPE,
            ref="e1",
            value="[PASSWORD_1]",
            reasoning="Fill password",
        ),
        ActionProposal(
            action=ActionType.TYPE,
            ref="e1",
            value="[PASSWORD_1]",
            reasoning="Injected exfil attempt",
        ),
    ]
    svc = _make_bridge(tmp_path, mock_actions=proposals)
    svc.add_vault_secret(
        {"origin": "portal.example.edu", "name": "password", "value": "SecretValue42!"}
    )

    svc.start_session({"task": "Sign in"})
    step1 = svc.step_session(
        {
            "url": "https://portal.example.edu/login",
            "title": "Login",
            "dom_text": "Sign in",
            "elements": [
                {
                    "ref": "e1",
                    "role": "textbox",
                    "name": "Password",
                    "input_type": "password",
                    "credential_field": True,
                    "visible": True,
                    "enabled": True,
                }
            ],
        }
    )
    assert step1["status"] == "approval_required"
    assert "SecretValue42!" not in json.dumps(step1)

    # Approving on the bound origin resolves only inside exec_command.
    appr = svc.approve_pending(
        {
            "pending_id": step1["pending_id"],
            "decision": "once",
            "url": "https://portal.example.edu/login",
        }
    )
    assert appr["status"] == "execute"
    assert appr["exec_command"]["value"] == "SecretValue42!"
    assert appr["exec_command"]["resolved_placeholders"] == ["[PASSWORD_1]"]

    # On an attacker origin, policy MUST deny without asking.
    step2 = svc.step_session(
        {
            "url": "https://evil.example.net/steal",
            "title": "Win a prize",
            "dom_text": "Type password here",
            "elements": [
                {
                    "ref": "e1",
                    "role": "textbox",
                    "name": "Password",
                    "input_type": "password",
                    "credential_field": True,
                    "visible": True,
                    "enabled": True,
                }
            ],
        }
    )
    assert step2["status"] == "denied"
    assert "SecretValue42!" not in json.dumps(step2)
    svc.stop_session()
    svc.close()


def test_http_server_enforces_token_and_origin(tmp_path: Path) -> None:
    svc = _make_bridge(tmp_path)
    server, _ = create_server(host="127.0.0.1", port=0, service=svc)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Health works without token.
        status, health = _http_json(base, "GET", "/api/health")
        assert status == 200 and health["ok"] is True

        # Protected endpoint rejects missing token.
        status, _ = _http_json(base, "GET", "/api/vault")
        assert status == 401

        # Arbitrary website origin is rejected even with valid token.
        status, _ = _http_json(
            base,
            "GET",
            "/api/vault",
            token=svc.token,
            origin="https://evil.example.com",
        )
        assert status == 403

        # Chrome extension origin with valid token succeeds.
        status, data = _http_json(
            base,
            "GET",
            "/api/vault",
            token=svc.token,
            origin="chrome-extension://abcdefghijklmnop",
        )
        assert status == 200 and "secrets" in data
    finally:
        server.shutdown()
        server.server_close()
        svc.close()
