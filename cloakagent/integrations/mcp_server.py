"""CloakAgent as a local MCP tool server.

Lets any MCP-capable agent -- Claude Code, Claude Desktop, an Agent SDK app --
drive a browser *through* CloakAgent. The client is the model: it never sees
the page, only the sanitized payload that crossed the privacy boundary, and it
acts by ref and placeholder exactly as CloakAgent's own loop does.

    cloakagent mcp --policy policy.yaml

Tools:

* ``cloak_open(url, task)``  start a task on a page; returns the sanitized view
* ``cloak_observe()``         re-observe the current page
* ``cloak_act(action, ...)``  propose one action; policy decides, then executes
* ``cloak_finish(success)``   end the task and write its change report

Approval works differently from the console: stdout is the protocol channel,
so there is no one to ask mid-call. An action that needs approval is declined
unless a grant covers it (``cloakagent grants add --origin HOST --tier ...``).
Grants never override a policy denial, and destructive actions cannot be
granted, so a client can never complete a payment or a deletion through this
server.

Transport: newline-delimited JSON-RPC 2.0 over stdio, no dependencies.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, TextIO

from cloakagent.core.types import ActionProposal, ActionType, SanitizedContext
from cloakagent.llm.base import LLMResult

SERVER_NAME = "cloakagent"
SERVER_VERSION = "0.2.0"
DEFAULT_PROTOCOL = "2025-06-18"

_INSTRUCTIONS = (
    "Browse and act on web pages without seeing sensitive data. Pages are shown "
    "as numbered elements (e1, e2, ...) with sensitive values replaced by "
    "placeholders such as [EMAIL_1]. To enter a protected value the user has "
    "saved, put its placeholder (for example [PASSWORD_1]) verbatim in `value`; "
    "it is filled in locally, only on the origin it belongs to. Start with "
    "cloak_open, act with cloak_act, end with cloak_finish."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "cloak_open",
        "description": (
            "Start a task: open `url` and return the page as CloakAgent's "
            "sanitized view. Ends any task already in progress."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Page to open."},
                "task": {"type": "string", "description": "What you are trying to do."},
            },
            "required": ["url", "task"],
        },
    },
    {
        "name": "cloak_observe",
        "description": "Return the current page as a fresh sanitized view.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "cloak_act",
        "description": (
            "Propose one action. Local policy allows, denies, or requires a "
            "pre-approved grant. Returns the decision and the page afterwards. "
            "Refs come from the most recent view only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "click", "type", "select", "press", "navigate",
                        "scroll", "submit", "wait",
                    ],
                },
                "ref": {"type": "string", "description": "Element ref, e.g. e3."},
                "value": {
                    "type": "string",
                    "description": "Text to type or option to select. Placeholders allowed.",
                },
                "url": {"type": "string", "description": "Destination for navigate."},
                "reasoning": {"type": "string", "description": "Why, in a sentence."},
            },
            "required": ["action"],
        },
    },
    {
        "name": "cloak_finish",
        "description": "End the task and write its change report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "success": {"type": "boolean"},
                "summary": {"type": "string"},
            },
            "required": ["success"],
        },
    },
]


class _ExternalModel:
    """Stands in for the adapter: the reasoning happens in the MCP client."""

    name = "mcp-client"
    model = "external"

    def propose(self, context: SanitizedContext) -> LLMResult:  # pragma: no cover
        raise RuntimeError("The MCP client chooses actions; propose() is never called.")


class ToolError(Exception):
    """Reported to the client as a tool error with a safe, fixed message."""


class CloakSession:
    """One browser and one task at a time, driven tool call by tool call."""

    def __init__(
        self,
        *,
        policy: Any,
        audit_path: Path,
        headless: bool = True,
        home: Path | None = None,
        settle_ms: int = 300,
        log: TextIO | None = None,
    ) -> None:
        self.policy = policy
        self.audit_path = audit_path
        self.headless = headless
        self.home = home
        self.settle_ms = settle_ms
        self.log = log or sys.stderr
        self.agent: Any = None
        self.task = ""
        self.task_id = ""
        self.step = 0
        self.context: SanitizedContext | None = None

    # -- lifecycle --------------------------------------------------------- #

    def _ensure_agent(self) -> Any:
        if self.agent is not None:
            return self.agent
        from cloakagent.core.agent import build_agent
        from cloakagent.policy.approval import AutoDeny
        from cloakagent.policy.grants import GrantStore, RememberingApproval
        from cloakagent.privacy.secret_store import SecretStore

        secrets = (
            [
                (info.category, value, [info.origin])
                for info, value in SecretStore(self.home).values_for(
                    self.policy.allowed_origins
                )
            ]
            if self.policy.allowed_origins
            else []
        )
        self.agent = build_agent(
            adapter=_ExternalModel(),
            policy=self.policy,
            audit_path=self.audit_path,
            headless=self.headless,
            secrets=secrets or None,
            settle_ms=self.settle_ms,
            on_progress=lambda line: print(line, file=self.log, flush=True),
        )
        # No console: only pre-approved grants can approve.
        self.agent.approval = RememberingApproval(AutoDeny(), GrantStore(self.home))
        return self.agent

    def close(self) -> None:
        if self.agent is None:
            return
        if self.task_id:
            self._end(False, "session closed")
        self.agent.observer.close()
        self.agent.audit.close()
        self.agent = None

    # -- tools ------------------------------------------------------------- #

    def open(self, url: str, task: str) -> str:
        agent = self._ensure_agent()
        if self.task_id:
            self._end(False, "superseded by a new task")
        self.task = task or "browse"
        self.task_id = f"mcp-{time.strftime('%H%M%S')}"
        self.step = 0
        agent.audit.begin_task(self.task_id, self.task, agent._config())
        agent.history.clear()
        agent.notes.clear()
        agent.approvals_requested = 0
        try:
            agent.observer.navigate(url)
        except Exception as exc:
            raise ToolError(f"Could not open the page ({type(exc).__name__}).") from None
        return self._view(header=self._placeholder_line())

    def observe(self) -> str:
        self._require_task()
        return self._view()

    def act(self, args: dict[str, Any]) -> str:
        self._require_task()
        if self.context is None:
            raise ToolError("Call cloak_observe first: there is no current view.")
        try:
            proposal = ActionProposal(
                action=ActionType(str(args.get("action", "")).lower()),
                ref=args.get("ref") or None,
                value=args.get("value"),
                url=args.get("url") or None,
                reasoning=str(args.get("reasoning") or ""),
            )
        except Exception:
            raise ToolError("Invalid action. See the tool's input schema.") from None
        if proposal.action in (ActionType.DONE, ActionType.ABORT, ActionType.UPLOAD):
            raise ToolError("Use cloak_finish to end the task; uploads are not offered here.")

        agent = self.agent
        executed_before = len(agent.history)
        terminal = agent.act(self.task, self.step, proposal, self.context)
        decision = agent.last_decision
        outcome = agent.history[-1] if len(agent.history) > executed_before else ""
        lines = [
            f"Decision: {decision.disposition} ({decision.tier}"
            + (f", rule {decision.rule}" if decision.rule else "")
            + ")",
        ]
        if decision.disposition == "deny":
            lines.append(f"Denied by local policy: {decision.reason}")
        elif outcome.endswith("declined by user") and decision.always_ask:
            lines.append(
                f"Not done: {decision.reason} A saved credential is not entered "
                "there without asking the user each time, and grants do not cover it."
            )
        elif outcome.endswith("declined by user"):
            lines.append(
                "Needs approval, and no grant covers it. Ask the user to run: "
                f"cloakagent grants add --origin {agent.observer.current_host()} "
                f"--tier {decision.tier}"
            )
        else:
            lines.append(f"Result: {outcome.rsplit('-> ', 1)[-1] if outcome else 'ok'}")
        if terminal is not None:  # pragma: no cover - done/abort are rejected above
            self._end(terminal.success, terminal.reason)
            return "\n".join(lines)
        return "\n".join(lines) + "\n\n" + self._view()

    def finish(self, success: bool, summary: str = "") -> str:
        self._require_task()
        report = self._end(bool(success), summary or ("done" if success else "stopped"))
        return (
            f"Task ended ({'success' if success else 'not completed'}) after "
            f"{self.step} observation(s).\n" + (f"Change report: {report}" if report else "")
        )

    # -- helpers ----------------------------------------------------------- #

    def _require_task(self) -> None:
        if not self.task_id or self.agent is None:
            raise ToolError("No task in progress. Call cloak_open first.")

    def _view(self, header: str = "") -> str:
        from cloakagent.core.agent import TaskResult

        self.step += 1
        perceived = self.agent.perceive(self.task, self.step)
        if isinstance(perceived, TaskResult):
            self.context = None
            raise ToolError(
                "The privacy boundary blocked this page: its sanitized view still "
                "held sensitive data, so nothing was sent."
            )
        self.context = perceived
        body = self.agent.last_payload
        return f"{header}\n\n{body}" if header else body

    def _placeholder_line(self) -> str:
        offered = self.agent.vault.offered_placeholders()
        if not offered:
            return "No saved secrets are available on the allowed origins."
        return "Saved secrets you may use by placeholder: " + ", ".join(
            f"{p} (only on {', '.join(self.agent.vault.bound_origins_of(p)) or 'the allowlist'})"
            for p in offered
        )

    def _end(self, success: bool, reason: str) -> str:
        agent = self.agent
        agent.audit.end_task(success=success, steps=self.step, reason=reason)
        agent._write_report(self.task_id)
        self.task_id = ""
        self.context = None
        return str(agent.last_report["markdown"]) if agent.last_report else ""


class McpServer:
    """JSON-RPC dispatch. `handle` is pure enough to test without stdio."""

    def __init__(self, session: CloakSession) -> None:
        self.session = session

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        msg_id = message.get("id")
        if msg_id is None:
            return None  # a notification: never answered
        try:
            result = self._dispatch(str(method), message.get("params") or {})
        except _MethodNotFound:
            return _error(msg_id, -32601, f"Method not found: {method}")
        except Exception as exc:  # pragma: no cover - defensive
            return _error(msg_id, -32603, f"Internal error ({type(exc).__name__})")
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            return {
                "protocolVersion": params.get("protocolVersion") or DEFAULT_PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": _INSTRUCTIONS,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self._call(str(params.get("name")), params.get("arguments") or {})
        raise _MethodNotFound(method)

    def _call(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        s = self.session
        try:
            if name == "cloak_open":
                text = s.open(str(args.get("url", "")), str(args.get("task", "")))
            elif name == "cloak_observe":
                text = s.observe()
            elif name == "cloak_act":
                text = s.act(args)
            elif name == "cloak_finish":
                text = s.finish(bool(args.get("success")), str(args.get("summary") or ""))
            else:
                return _tool_text(f"Unknown tool {name!r}.", error=True)
        except ToolError as exc:
            return _tool_text(str(exc), error=True)
        except Exception as exc:
            # Exception messages from the browser can quote page content, so
            # only the type crosses.
            return _tool_text(f"The action failed ({type(exc).__name__}).", error=True)
        return _tool_text(text)

    def serve(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        try:
            for line in stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    response: dict[str, Any] | None = _error(None, -32700, "Parse error")
                else:
                    response = self.handle(message) if isinstance(message, dict) else None
                if response is not None:
                    stdout.write(json.dumps(response) + "\n")
                    stdout.flush()
        finally:
            self.session.close()


class _MethodNotFound(Exception):
    pass


def _tool_text(text: str, *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": error}


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}
