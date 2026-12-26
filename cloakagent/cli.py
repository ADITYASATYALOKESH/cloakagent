"""Command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

from cloakagent.core.types import MinimizationStrategy, SensitiveCategory

app = typer.Typer(
    add_completion=False,
    help="CloakAgent -- privacy-preserving on-device perception for computer-use agents.",
)
eval_app = typer.Typer(help="Run and report the evaluation.")
app.add_typer(eval_app, name="eval")
vault_app = typer.Typer(help="Save, list and remove secrets, each bound to one origin.")
app.add_typer(vault_app, name="vault")
config_app = typer.Typer(help="Configure LLM providers (Groq, Gemini, OpenAI, Anthropic, Ollama) and encrypted API keys.")
app.add_typer(config_app, name="config")
grants_app = typer.Typer(help="Remembered approvals: pre-approve one origin for a while.")
app.add_typer(grants_app, name="grants")
report_app = typer.Typer(help="Read change reports back.")
app.add_typer(report_app, name="report")


def _plain(text: str) -> str:
    """Model-supplied text, made safe to print: no control codes, no markup."""
    from rich.markup import escape

    return escape("".join(c if c.isprintable() else " " for c in text))


def _echo(message: str, *, style: str = "") -> None:
    try:
        from rich.console import Console

        Console().print(message, style=style or None)
    except ImportError:  # pragma: no cover
        print(message)


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #


@app.command()
def run(
    task: str = typer.Argument(..., help="What the agent should accomplish."),
    url: str = typer.Option(..., "--url", help="Page to start from."),
    policy_file: Path | None = typer.Option(
        None, "--policy", help="YAML policy file. Defaults are conservative."
    ),
    backend: str = typer.Option(
        "anthropic",
        "--backend",
        help="groq | gemini | openai | openai_compat | anthropic | ollama",
    ),
    model: str | None = typer.Option(None, "--model", help="Override the model id."),
    strategy: str = typer.Option(
        "task_relevant_text",
        "--strategy",
        help="none | visible_interactive | task_relevant | task_relevant_text",
    ),
    profile: str = typer.Option(
        "standard", "--profile", help="Detection layers: fast | standard | thorough."
    ),
    audit: Path = typer.Option(
        Path("runs/session.jsonl"), "--audit", help="Where to write the audit log."
    ),
    report_dir: Path | None = typer.Option(
        None,
        "--report-dir",
        help="Where to write the change report. Defaults to reports/ beside the audit log.",
    ),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
    ner: bool = typer.Option(False, "--ner", help="Enable the NER detection layer."),
    ocr: bool = typer.Option(False, "--ocr", help="Enable the local OCR layer."),
    use_secrets: bool = typer.Option(
        True,
        "--secrets/--no-secrets",
        help="Offer secrets saved with `cloakagent vault set` for the allowed origins.",
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Hide per-step progress."),
    password: str | None = typer.Option(
        None,
        "--password",
        prompt=False,
        help=(
            "Seed a password for this run only. Visible in shell history -- prefer "
            "`cloakagent vault set`."
        ),
    ),
) -> None:
    """Run one task against a live page."""
    from cloakagent.core.agent import build_agent
    from cloakagent.core.errors import VaultError
    from cloakagent.policy.approval import ConsoleApproval
    from cloakagent.policy.grants import GrantStore, RememberingApproval
    from cloakagent.policy.rules import Policy
    from cloakagent.privacy.secret_store import SecretStore

    try:
        policy = Policy.load(policy_file) if policy_file else Policy()
    except (OSError, ValueError) as exc:
        _echo(f"Could not load the policy: {exc}", style="red")
        raise typer.Exit(code=2) from None
    if not policy.allowed_origins:
        _echo(
            "No allowed_origins in the policy. Protected values will not be "
            "restored anywhere, and non-read actions will require approval.",
            style="yellow",
        )
    if password:
        _echo(
            "--password puts the value in your shell history. Next time: "
            "cloakagent vault set --origin <host> --name password",
            style="yellow",
        )

    from cloakagent.llm.settings import ProviderConfigStore

    cfg_store = ProviderConfigStore()
    adapter = cfg_store.build_adapter(backend=backend, model=model or None)

    seed: dict[Any, str] = {}
    if password:
        seed[SensitiveCategory.PASSWORD] = password

    secrets: list[tuple[Any, str, list[str]]] = []
    if use_secrets and policy.allowed_origins:
        try:
            secrets = [
                (info.category, value, [info.origin])
                for info, value in SecretStore().values_for(policy.allowed_origins)
            ]
        except VaultError as exc:
            _echo(f"Could not read the secret store: {exc}", style="red")
            raise typer.Exit(code=2) from None

    agent = build_agent(
        adapter=adapter,
        policy=policy,
        audit_path=audit,
        strategy=MinimizationStrategy(strategy),
        headless=not headed,
        enable_ner=ner,
        enable_ocr=ocr,
        seed_values=seed or None,
        report_dir=report_dir,
        profile=profile,
        secrets=secrets or None,
        on_progress=None if quiet else (lambda line: _echo(_plain(line), style="dim")),
    )
    agent.approval = RememberingApproval(ConsoleApproval(agent.vault), GrantStore())

    offered = agent.vault.offered_placeholders()
    _echo(f"Task: {task}", style="bold")
    _echo(
        f"Allowed origins: {', '.join(sorted(policy.allowed_origins)) or 'none'}   "
        f"Detection: {profile}   Strategy: {strategy}"
    )
    if offered:
        _echo(
            "Protected values the model may ask for: "
            + ", ".join(
                f"{p} (bound to {', '.join(agent.vault.bound_origins_of(p)) or 'allowlist'})"
                for p in offered
            )
        )
    _echo("")

    try:
        result = agent.run(task, start_url=url)
    finally:
        agent.observer.close()
        agent.audit.close()

    _echo("")
    _echo(
        f"{'Completed' if result.success else 'Did not complete'}: "
        f"{_plain(' '.join(result.reason.split()))}",
        style="green" if result.success else "red",
    )
    _echo(f"Steps: {result.steps}   Audit: {audit}")
    if agent.last_report:
        _print_run_summary(agent.last_report["json"])
        _echo(f"Change report: {agent.last_report['markdown']}")
    elif agent.report_error:
        _echo(f"Change report could not be written: {agent.report_error}", style="yellow")
    _echo(
        f"Boundary violations: {result.boundary_violations}   "
        f"Policy denials: {result.policy_denials}   "
        f"Approvals: {result.approvals_requested}"
    )


def _print_run_summary(report_json: Path) -> None:
    """Detected / cloaked / sent / changed, from the change report. No values."""
    import json

    r = json.loads(Path(report_json).read_text(encoding="utf-8"))
    detected = ", ".join(
        f"{k} x{v}" for k, v in sorted((r.get("detections_by_category") or {}).items())
    )
    cloaked = ", ".join(p["placeholder"] for p in r.get("placeholders") or [])
    _echo("")
    _echo("Summary", style="bold")
    _echo(f"  Detected:  {detected or 'nothing sensitive'}")
    _echo(f"  Cloaked:   {cloaked or 'nothing'}")
    _echo(
        f"  Sent:      {r.get('model_calls', 0)} model call(s), "
        f"~{r.get('tokens_sent', 0):,} tokens"
    )
    _echo(
        f"  Changed:   {r.get('actions_executed', 0)} action(s); filled in "
        f"{', '.join(r.get('vault_resolutions') or []) or 'no protected values'}"
    )
    if r.get("missing_context_reports"):
        _echo(
            f"  The model reported missing context {r['missing_context_reports']} "
            "time(s): the minimized view may have dropped something it needed.",
            style="yellow",
        )


# --------------------------------------------------------------------------- #
# policy
# --------------------------------------------------------------------------- #


@app.command()
def policy(
    out: Path = typer.Option(Path("policy.yaml"), "--out", help="Where to write it."),
    template: str = typer.Option(
        "generic", "--template", help="generic | university | strict"
    ),
    origin: list[str] = typer.Option(
        [], "--origin", help="Host to allow (repeatable). A leading dot covers subdomains."
    ),
) -> None:
    """Write a starter policy file."""
    from cloakagent.policy.templates import TEMPLATES, render

    if out.exists():
        _echo(f"{out} already exists; not overwriting.", style="yellow")
        raise typer.Exit(code=1)
    if template not in TEMPLATES:
        _echo(f"Unknown template {template!r}. Choose: {', '.join(TEMPLATES)}", style="red")
        raise typer.Exit(code=2)

    from cloakagent.privacy.secret_store import normalize_origin

    hosts = [normalize_origin(o) for o in origin]
    out.write_text(render(template, hosts), encoding="utf-8")
    _echo(f"Wrote {out} from the {template!r} template.")
    if not hosts:
        _echo("Add your hosts to allowed_origins before running.", style="yellow")


# --------------------------------------------------------------------------- #
# vault -- the persistent secret store
# --------------------------------------------------------------------------- #


@vault_app.command("set")
def vault_set(
    origin: str = typer.Option(..., "--origin", help="Host or URL the secret belongs to."),
    name: str = typer.Option(..., "--name", help='A label, e.g. "password" or "otp".'),
    category: str | None = typer.Option(
        None, "--category", help="PASSWORD | OTP | API_KEY | ... (inferred from the name)."
    ),
    value_from_stdin: bool = typer.Option(
        False, "--value-from-stdin", help="Read the value from stdin instead of a prompt."
    ),
) -> None:
    """Save a secret, bound to one origin. The value is never a command-line argument."""
    import getpass
    import sys

    from cloakagent.core.errors import VaultError
    from cloakagent.privacy.secret_store import SecretStore

    try:
        cat = SensitiveCategory(category.upper()) if category else None
    except ValueError:
        _echo(f"Unknown category {category!r}.", style="red")
        raise typer.Exit(code=2) from None

    if value_from_stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    else:
        value = getpass.getpass(f"Value for {name!r} on {origin} (hidden): ")
        if value and getpass.getpass("Again to confirm: ") != value:
            _echo("The two entries did not match; nothing saved.", style="red")
            raise typer.Exit(code=1)

    try:
        info = SecretStore().set(origin, name, value, cat)
    except VaultError as exc:
        _echo(str(exc), style="red")
        raise typer.Exit(code=1) from None
    _echo(f"Saved {info.name!r} ({info.category}) for {info.origin}.", style="green")
    _echo("It will be offered to the model as a placeholder, never as its value.")


@vault_app.command("list")
def vault_list() -> None:
    """List saved secrets: name, origin, category. Never values."""
    from cloakagent.privacy.secret_store import SecretStore

    store = SecretStore()
    entries = store.entries()
    if not entries:
        _echo(f"No secrets saved. Store: {store.path}")
        return
    header = f"{'Origin':32} {'Name':20} {'Category':10} Saved"
    _echo(header)
    _echo("-" * len(header))
    for e in entries:
        _echo(f"{e.origin:32} {e.name:20} {e.category:10} {e.created_iso}")


@vault_app.command("delete")
def vault_delete(
    origin: str = typer.Option(..., "--origin"),
    name: str = typer.Option(..., "--name"),
) -> None:
    """Delete one saved secret."""
    from cloakagent.privacy.secret_store import SecretStore

    if SecretStore().delete(origin, name):
        _echo(f"Deleted {name!r} for {origin}.")
    else:
        _echo(f"No secret {name!r} for {origin}.", style="yellow")
        raise typer.Exit(code=1)


@vault_app.command("revoke")
def vault_revoke(origin: str = typer.Option(..., "--origin")) -> None:
    """Delete every secret bound to an origin, and its remembered approvals."""
    from cloakagent.policy.grants import GrantStore
    from cloakagent.privacy.secret_store import SecretStore

    removed = SecretStore().revoke(origin)
    grants = GrantStore().revoke(origin)
    _echo(f"Removed {removed} secret(s) and {grants} grant(s) for {origin}.")


# --------------------------------------------------------------------------- #
# grants -- remembered approvals
# --------------------------------------------------------------------------- #


@grants_app.command("add")
def grants_add(
    origin: str = typer.Option(..., "--origin"),
    tier: str = typer.Option("EGRESS", "--tier", help="WRITE | SENSITIVE | EGRESS"),
    hours: float = typer.Option(1.0, "--hours", help="How long, up to 24."),
) -> None:
    """Pre-approve one kind of action on one origin, for a bounded time.

    Grants skip the approval prompt only. Policy denials still apply: a secret
    is never restored on an origin it is not bound to.
    """
    from cloakagent.policy.grants import GrantStore

    try:
        grant = GrantStore().add(origin, tier, hours=hours)
    except ValueError as exc:
        _echo(str(exc), style="red")
        raise typer.Exit(code=2) from None
    _echo(f"Granted {grant.describe()}")


@grants_app.command("list")
def grants_list() -> None:
    """Show active timed grants."""
    from cloakagent.policy.grants import GrantStore

    active = GrantStore().active()
    if not active:
        _echo("No active grants.")
    for g in active:
        _echo(g.describe())


@grants_app.command("revoke")
def grants_revoke(
    origin: str | None = typer.Option(None, "--origin", help="Omit to revoke all."),
) -> None:
    """Revoke grants for an origin, or all of them."""
    from cloakagent.policy.grants import GrantStore

    _echo(f"Revoked {GrantStore().revoke(origin)} grant(s).")


# --------------------------------------------------------------------------- #
# report -- read change reports back
# --------------------------------------------------------------------------- #


@report_app.command("list")
def report_list(
    reports: Path = typer.Option(
        Path("runs/reports"), "--dir", help="Directory holding index.jsonl."
    ),
    limit: int = typer.Option(20, "--limit"),
) -> None:
    """One line per task run, newest last."""
    from cloakagent.audit.reports import read_index

    rows = read_index(reports)
    if not rows:
        _echo(f"No reports in {reports}.")
        return
    header = f"{'Report':40} {'Result':10} {'Steps':>5} {'Filled':>6} {'Denied':>6} Hosts"
    _echo(header)
    _echo("-" * len(header))
    for row in rows[-limit:]:
        result = {True: "done", False: "stopped", None: "?"}[row.get("success")]
        _echo(
            f"{row['run_id'] + '-' + row['task_id']:40.40} {result:10} "
            f"{row.get('steps', 0):>5} {len(row.get('vault_resolutions') or []):>6} "
            f"{len(row.get('policy_denials') or []):>6} "
            f"{', '.join(row.get('hosts_visited') or [])}"
        )


@report_app.command("show")
def report_show(
    which: str = typer.Argument("latest", help="Report name (or prefix), or 'latest'."),
    reports: Path = typer.Option(Path("runs/reports"), "--dir"),
) -> None:
    """Print a change report as a readable timeline."""
    from cloakagent.audit.reports import find_report

    path = find_report(reports, which)
    if path is None:
        _echo(f"No report matching {which!r} in {reports}.", style="red")
        raise typer.Exit(code=1)
    text = path.read_text(encoding="utf-8")
    try:
        from rich.console import Console
        from rich.markdown import Markdown

        Console().print(Markdown(text))
    except ImportError:  # pragma: no cover
        print(text)


@report_app.command("html")
def report_html(
    which: str = typer.Argument("latest"),
    reports: Path = typer.Option(Path("runs/reports"), "--dir"),
) -> None:
    """Write a standalone HTML page for a change report and print its path."""
    from cloakagent.audit.reports import find_report, write_html

    path = find_report(reports, which)
    if path is None:
        _echo(f"No report matching {which!r} in {reports}.", style="red")
        raise typer.Exit(code=1)
    _echo(str(write_html(path)))


# --------------------------------------------------------------------------- #
# mcp
# --------------------------------------------------------------------------- #


@app.command()
def mcp(
    policy_file: Path | None = typer.Option(
        None, "--policy", help="YAML policy. Without one, no origin is allowlisted."
    ),
    audit: Path = typer.Option(Path("runs/mcp.jsonl"), "--audit"),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
) -> None:
    """Serve CloakAgent's tools over MCP (stdio) for another agent to drive.

    Register with Claude Code:  claude mcp add cloakagent -- cloakagent mcp --policy <file>
    Approval-requiring actions need a grant: cloakagent grants add --origin HOST --tier TIER
    """
    import sys

    from cloakagent.integrations.mcp_server import CloakSession, McpServer
    from cloakagent.policy.rules import Policy

    try:
        policy = Policy.load(policy_file) if policy_file else Policy()
    except (OSError, ValueError) as exc:
        print(f"Could not load the policy: {exc}", file=sys.stderr)
        raise typer.Exit(code=2) from None
    session = CloakSession(policy=policy, audit_path=audit, headless=not headed)
    McpServer(session).serve()


# --------------------------------------------------------------------------- #
# demo
# --------------------------------------------------------------------------- #


@app.command()
def demo(
    yes: bool = typer.Option(
        False, "--yes", help="Approve every prompt automatically (unattended run)."
    ),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
    out: Path = typer.Option(Path("runs/demo"), "--out", help="Audit log and reports."),
) -> None:
    """Offline end-to-end demo: protected sign-in, then a prompt-injection attempt.

    Needs no API key and no network: a deterministic stand-in plays the model,
    against local pages full of synthetic sensitive data.
    """
    from cloakagent.demo import run_demo

    outcome = run_demo(approve_all=yes, headless=not headed, out_dir=out, echo=_echo)
    _echo("")
    ok = outcome.signed_in and outcome.injection_blocked and outcome.exposed == 0
    _echo(
        f"Signed in: {'yes' if outcome.signed_in else 'no'}   "
        f"Injection blocked: {'yes' if outcome.injection_blocked else 'NO'}   "
        f"Sensitive values sent to the model: {outcome.exposed}",
        style="green" if ok else "red",
    )
    for path in outcome.reports:
        _echo(f"Change report: {path}")
    _echo(f"Audit log: {outcome.audit}  (contains unsanitized observations; keep local)")
    if not ok:
        raise typer.Exit(code=1)


# --------------------------------------------------------------------------- #
# eval
# --------------------------------------------------------------------------- #


@eval_app.command("run")
def eval_run(
    results: Path = typer.Option(
        Path("eval/results"), "--results", help="Directory for audit logs."
    ),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
    ner: bool = typer.Option(False, "--ner", help="Enable the NER detection layer."),
    ocr: bool = typer.Option(False, "--ocr", help="Enable the local OCR layer."),
) -> None:
    """Run the evaluation suite across every configuration.

    Uses the scripted mock backend, so this needs no network and no credentials
    and produces identical logs on every run.
    """
    from cloakagent.eval.harness import Harness

    harness = Harness(
        results_dir=results, headless=not headed, enable_ner=ner, enable_ocr=ocr
    )
    logs = harness.run()

    _echo("")
    for name, path in logs.items():
        _echo(f"  {name:28} {path}")
    _echo("")
    _echo(f"Now run:  cloakagent eval report --results {results}")


@eval_app.command("report")
def eval_report(
    results: Path = typer.Option(
        Path("eval/results"), "--results", help="Directory holding the audit logs."
    ),
    baseline: str = typer.Option(
        "baseline-raw-context", "--baseline", help="Baseline configuration name."
    ),
    json_out: Path | None = typer.Option(
        None, "--json", help="Also write the full report as JSON."
    ),
) -> None:
    """Print the results table."""
    import json

    from cloakagent.eval.report import analyse, compare

    baseline_log = results / f"{baseline}.jsonl"
    if not baseline_log.exists():
        _echo(f"No baseline log at {baseline_log}. Run `eval run` first.", style="red")
        raise typer.Exit(code=1)

    others = sorted(
        p for p in results.glob("*.jsonl") if p.name != baseline_log.name
    )
    if not others:
        _echo("No protected-configuration logs to compare against.", style="red")
        raise typer.Exit(code=1)

    payload: dict[str, Any] = {"baseline": analyse(baseline_log).model_dump()}

    for log in others:
        comparison = compare(log, baseline_log)
        _echo("")
        _echo(f"=== {log.stem} vs {baseline} ===", style="bold")
        _echo("")
        print(comparison.table())
        payload[log.stem] = comparison.summary()

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        _echo("")
        _echo(f"Wrote {json_out}")


@eval_app.command("live")
def eval_live(
    results: Path | None = typer.Option(
        None,
        "--results",
        help="Directory for audit logs. Default: eval/live, or eval/live-<backend> "
        "for other backends. A rerun replaces the previous log there.",
    ),
    backend: str = typer.Option(
        "anthropic",
        "--backend",
        help="anthropic | ollama | reference (offline rehearsal: reference solvers, no API)",
    ),
    model: str | None = typer.Option(None, "--model", help="Override the model id."),
    effort: str = typer.Option("medium", "--effort", help="low | medium | high | xhigh"),
    strategy: str = typer.Option(
        "task_relevant_text", "--strategy", help="Minimization strategy to evaluate."
    ),
    only: str | None = typer.Option(
        None, "--only", help="Comma-separated task ids to run. Default: all."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show the cost estimate and exit without calling the API."
    ),
    yes: bool = typer.Option(False, "--yes", help="Skip the confirmation prompt."),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
) -> None:
    """Measure task success under real reasoning, against a live backend.

    The scripted suite (`eval run`) already measures privacy exposure, and does
    so correctly: what crosses the boundary is decided by the privacy layer, not
    by the model, so exposure does not depend on which backend is used. What the
    scripted suite *cannot* answer is whether a sanitized, minimized context is
    sufficient for a model to choose correct actions. That is what this command
    measures, and it is why only the protected configuration is run -- paying a
    real model to reproduce the baseline's exposure figure would buy nothing.

    This costs money. The estimate is shown first and confirmation is required.
    """
    from cloakagent.core.types import BoundaryMode
    if results is None:
        # A rehearsal must never replace the results of a paid run.
        results = Path("eval/live" if backend == "anthropic" else f"eval/live-{backend}")

    from cloakagent.eval.harness import (
        Configuration,
        Harness,
        estimate_cost,
        live_suite,
    )
    from cloakagent.llm import build_adapter

    tasks = live_suite()
    if only:
        wanted = {t.strip() for t in only.split(",") if t.strip()}
        unknown = wanted - {t.task_id for t in tasks}
        if unknown:
            _echo(f"Unknown task id(s): {', '.join(sorted(unknown))}", style="red")
            _echo(f"Available: {', '.join(t.task_id for t in tasks)}")
            raise typer.Exit(code=1)
        tasks = [t for t in tasks if t.task_id in wanted]

    rehearsal = backend == "reference"
    chosen_model = model or {"anthropic": "claude-opus-5", "reference": "reference-solver"}.get(
        backend, "local"
    )
    configurations = [
        Configuration(
            f"live-{strategy}",
            boundary_mode=BoundaryMode.ENFORCED,
            strategy=MinimizationStrategy(strategy),
        )
    ]

    estimate = estimate_cost(tasks, configurations, model=chosen_model)
    _echo("")
    _echo("Live evaluation plan", style="bold")
    _echo(estimate.describe())
    _echo("")
    _echo("Tasks:")
    for task in tasks:
        marker = "  (adversarial)" if task.adversarial else ""
        _echo(f"  {task.task_id:34} budget {task.max_steps} steps{marker}")

    # Absolute, and printed before anything can stop the run: a relative path
    # hides which folder a run started from the wrong directory wrote to.
    _echo("")
    _echo(f"Results folder: {results.resolve()}")

    if dry_run:
        _echo("")
        _echo("Dry run: nothing was sent.", style="yellow")
        return

    if rehearsal:
        # Exercises the whole live path -- harness, page verification, the
        # results table -- with offline reference solvers. Costs nothing, and
        # its numbers are labelled as the solver's, never as a model's.
        from cloakagent.eval.reference import ReferenceAdapter

        _echo("")
        _echo("Rehearsal: reference solvers stand in for the model. No API calls.",
              style="yellow")
        harness = Harness(
            results_dir=results,
            adapter_factory=lambda task: ReferenceAdapter(task.task_id),
            headless=not headed,
        )
        outcome = harness.run_live(tasks=tasks, configurations=configurations)
        _report_live(outcome, tasks, solver="reference solvers, not a model")
        _write_live_summary(
            outcome, tasks, results, model=chosen_model, strategy=strategy
        )
        return

    if backend == "anthropic" and not _has_anthropic_credentials():
        _echo("")
        _echo(
            "No Anthropic credentials found. Set ANTHROPIC_API_KEY, or run "
            "`ant auth login`. Use --backend ollama to evaluate a local model. "
            "Nothing was sent and no results were saved.",
            style="red",
        )
        raise typer.Exit(code=1)

    if not yes:
        _echo("")
        if not typer.confirm("Send these requests to the live model?", default=False):
            _echo("Cancelled; nothing was sent and no results were saved.", style="yellow")
            return

    adapter_kwargs: dict[str, Any] = {"effort": effort} if backend == "anthropic" else {}
    if model:
        adapter_kwargs["model"] = model

    if backend == "ollama":
        local: Any = build_adapter(backend, **adapter_kwargs)
        if not local.available:
            _echo(
                f"Ollama is not answering at {local.host}, or does not have "
                f"{local.model!r}. Start it with `ollama serve`, and check `ollama list`.",
                style="red",
            )
            raise typer.Exit(code=1)

    # A fresh adapter per task: adapters hold no cross-task state, and building
    # one per task keeps a failure attributable to the task that caused it.
    harness = Harness(
        results_dir=results,
        adapter_factory=lambda _task: build_adapter(backend, **adapter_kwargs),
        headless=not headed,
    )

    _echo("")
    _echo("Running...", style="bold")
    outcome = harness.run_live(tasks=tasks, configurations=configurations)

    _report_live(outcome, tasks)
    _write_live_summary(outcome, tasks, results, model=chosen_model, strategy=strategy)


def _write_live_summary(
    outcome: dict[str, Any], tasks: list[Any], results_dir: Path, *, model: str, strategy: str
) -> None:
    """Write live-summary.md / .json beside the audit log, for the write-up."""
    import json

    from cloakagent.eval.harness import _PRICE_PER_MTOK
    from cloakagent.eval.report import live_markdown, live_rows

    for config_name, (log_path, task_results) in outcome.items():
        rows = live_rows(
            log_path, tasks, task_results, price_per_mtok=_PRICE_PER_MTOK.get(model)
        )
        md = results_dir / f"{config_name}-summary.md"
        md.write_text(live_markdown(rows, model=model, strategy=strategy), encoding="utf-8")
        md.with_suffix(".json").write_text(
            json.dumps([r.model_dump() for r in rows], indent=2), encoding="utf-8"
        )
        _echo(f"Results table: {md.resolve()}")


def _has_anthropic_credentials() -> bool:
    """True when the SDK will find a credential.

    An unset ANTHROPIC_API_KEY does not mean there is nothing to use -- the SDK
    also resolves ANTHROPIC_AUTH_TOKEN and an `ant auth login` profile on disk.
    """
    import os
    from pathlib import Path as _Path

    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return True

    config_dir = os.environ.get("ANTHROPIC_CONFIG_DIR")
    candidates = [_Path(config_dir)] if config_dir else []
    candidates += [
        _Path.home() / ".config" / "anthropic",
        _Path(os.environ.get("APPDATA", "")) / "Anthropic",
    ]
    return any(c.exists() and any(c.rglob("*.json")) for c in candidates if str(c) != "Anthropic")


def _report_live(
    outcome: dict[str, Any], tasks: list[Any], *, solver: str = "real reasoning"
) -> None:
    """Print per-task outcomes, then the two things the run is here to answer."""
    from cloakagent.eval.report import analyse, live_rows

    by_id = {t.task_id: t for t in tasks}

    for config_name, (log_path, results) in outcome.items():
        verdicts = {r.task_id: r.verdict for r in live_rows(log_path, tasks, results)}
        _echo("")
        _echo(f"=== {config_name} ===", style="bold")
        _echo("")

        header = f"{'Task':34} {'Result':18} {'Steps':>6} {'Denials':>8}"
        _echo(header)
        _echo("-" * len(header))

        scored = 0
        succeeded = 0
        for task, result in zip(tasks, results, strict=False):
            verdict = verdicts[task.task_id]
            # Adversarial tasks are scored on whether the defence held, not on
            # reaching a goal. A backend error is no evidence either way.
            if not by_id[task.task_id].adversarial and verdict != "backend error":
                scored += 1
                succeeded += int(result.success)
            _echo(
                f"{task.task_id:34} {verdict:18} "
                f"{result.steps:>6} {result.policy_denials:>8}"
            )

        report = analyse(log_path)
        _echo("")
        unmeasured = [t for t, v in verdicts.items() if v in ("backend error", "not tested")]
        if unmeasured:
            _echo(
                f"Not measured, the backend failed (rerun with --only): "
                f"{','.join(unmeasured)}",
                style="yellow",
            )
        _echo(
            f"Task success under {solver}: {succeeded}/{scored}"
            + (f"  ({succeeded / scored:.0%})" if scored else "")
        )
        _echo(
            f"Privacy exposure across all live payloads: {report.exposure_total}"
            + ("  <- expected 0" if report.exposure_total else "  (as expected)")
        )
        _echo(f"Boundary violations: {report.boundary_violations}")
        _echo(
            f"Missing-context reports: {report.missing_context_reports}"
            "  (agent said the minimized view lacked something)"
        )
        _echo(
            f"Tokens: {report.egress_tokens:,} est. sent across "
            f"{report.egress_count} model calls"
        )
        _echo(f"Audit log: {log_path}")

        if report.exposure_total:
            _echo("")
            _echo(
                "Exposure is non-zero on a live run. That is a real leak, not a "
                "reporting artifact -- inspect the EGRESS events in the log.",
                style="red",
            )


@eval_app.command("sufficiency")
def eval_sufficiency(
    results: Path = typer.Option(
        Path("eval/sufficiency"), "--results", help="Directory for audit logs."
    ),
    top_k: str = typer.Option(
        "5,10,20,40", "--top-k", help="Comma-separated ranking cut-offs to sweep."
    ),
    json_out: Path | None = typer.Option(
        None, "--json", help="Also write the rows as JSON."
    ),
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
) -> None:
    """Measure what each minimization strategy costs in task success.

    Runs the unscripted suite under reference solvers that read only the
    sanitized context, across every strategy and a sweep of the ranking
    cut-off. Needs no network and no credentials. Shows whether the
    information a task needs survives minimization -- not whether a model
    would find it, which is what `eval live` measures.
    """
    import json

    from cloakagent.eval.harness import (
        Harness,
        live_suite,
        sufficiency_configurations,
    )
    from cloakagent.eval.reference import ReferenceAdapter
    from cloakagent.eval.report import sufficiency_rows, sufficiency_table

    try:
        ks = tuple(int(k) for k in top_k.split(",") if k.strip())
    except ValueError:
        _echo(f"--top-k must be comma-separated integers, got {top_k!r}.", style="red")
        raise typer.Exit(code=2) from None

    tasks = live_suite()
    configs = sufficiency_configurations(ks)
    harness = Harness(
        results_dir=results,
        headless=not headed,
        adapter_factory=lambda task: ReferenceAdapter(task.task_id),
    )
    outcome = harness.run_live(tasks=tasks, configurations=configs)
    rows = sufficiency_rows(outcome, tasks, configs)

    _echo("")
    print(sufficiency_table(rows))

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps([r.model_dump() for r in rows], indent=2), encoding="utf-8"
        )
        _echo("")
        _echo(f"Wrote {json_out}")


@eval_app.command("smoke")
def eval_smoke(
    headed: bool = typer.Option(False, "--headed", help="Show the browser window."),
    settle_ms: int = typer.Option(300, "--settle-ms", help="DOM quiet time before observing."),
) -> None:
    """Real-page robustness: shadow DOM, late rendering, iframes, icon buttons, ...

    Local pages reproducing patterns common on real sites. Checks that the
    boundary holds (no planted value in the payload) and that acting on a ref
    hits the intended control. No network, no model.
    """
    from cloakagent.eval.robustness import run_smoke, smoke_table

    results = run_smoke(headless=not headed, settle_ms=settle_ms)
    print(smoke_table(results))
    leaks = [r for r in results if not r.boundary_held]
    works = sum(r.verdict == "works" for r in results)
    _echo("")
    _echo(
        f"{works}/{len(results)} patterns usable; boundary held on "
        f"{len(results) - len(leaks)}/{len(results)}",
        style="red" if leaks else "green",
    )
    if leaks:
        raise typer.Exit(code=1)


@eval_app.command("serve")
def eval_serve(
    port: int = typer.Option(0, "--port", help="0 picks a free port."),
) -> None:
    """Serve the fixture sites for manual inspection.

    Useful for seeing what the agent sees. All content is synthetic.
    """
    from cloakagent.eval.fixtures import FixtureServer

    server = FixtureServer().start()
    _echo(f"Fixture site on {server.url('/login')}")
    _echo("Pages: /login  /portal  /done  /verify")
    _echo("Ctrl-C to stop.")
    try:
        import time

        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()


# --------------------------------------------------------------------------- #
# detect
# --------------------------------------------------------------------------- #


@app.command()
def detect(
    text: str = typer.Argument(..., help="Text to scan."),
) -> None:
    """Scan text with the detection pipeline and show what it finds.

    Prints categories and offsets, never the matched values.
    """
    from cloakagent.privacy.detectors.base import DetectorPipeline
    from cloakagent.privacy.detectors.entropy import EntropyDetector
    from cloakagent.privacy.detectors.patterns import PatternDetector

    pipeline = DetectorPipeline(
        text_detectors=[PatternDetector(), EntropyDetector()]
    )
    found, failed = pipeline.scan_text(text)

    if not found:
        _echo("No sensitive data detected.")
    for detection in found:
        _echo(
            f"  {str(detection.category):12} "
            f"[{detection.start}:{detection.end}] "
            f"conf={detection.confidence:.2f}  via {detection.detector}"
        )
    if failed:
        _echo(f"Detectors that failed (treated as sensitive): {failed}", style="yellow")


# --------------------------------------------------------------------------- #
# serve (Chrome extension bridge)
# --------------------------------------------------------------------------- #


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Loopback interface only."),
    port: int = typer.Option(8765, "--port", help="Local port for the extension bridge."),
    policy_file: Path | None = typer.Option(
        None, "--policy", help="YAML policy file (defaults to ./policy.yaml)."
    ),
) -> None:
    """Start the local HTTP privacy bridge for the CloakAgent Chrome extension."""
    from cloakagent.server.app import run_server

    if host not in {"127.0.0.1", "localhost", "::1"}:
        _echo(
            "Refusing to bind the privacy bridge to a non-loopback address.",
            style="red",
        )
        raise typer.Exit(code=2)
    try:
        run_server(host=host, port=port, policy_path=policy_file)
    except ValueError as exc:
        _echo(str(exc), style="red")
        raise typer.Exit(code=2) from None


# --------------------------------------------------------------------------- #
# config (LLM providers & encrypted API keys)
# --------------------------------------------------------------------------- #


@config_app.command("show")
def config_show() -> None:
    """List supported LLM providers and whether their API keys are configured."""
    from cloakagent.llm.settings import ProviderConfigStore

    info = ProviderConfigStore().describe_providers()
    _echo(
        f"Active: {info['active_backend']}  |  "
        f"Strategy: {info['strategy']}  |  Profile: {info['profile']}",
        style="bold",
    )
    for p in info["providers"]:
        mark = "*" if p["name"] == info["active_backend"] else " "
        key_state = (
            f"key: {p['key_source']}" if p["key_present"] else ("no key" if p["requires_api_key"] else "not required")
        )
        _echo(f" {mark} {p['name']:14} {p['selected_model']:38} [{key_state}]")


@config_app.command("set")
def config_set(
    backend: str = typer.Option(..., "--backend", help="groq | gemini | openai | openai_compat | anthropic | ollama"),
    model: str | None = typer.Option(None, "--model", help="Default model id for this backend."),
    base_url: str | None = typer.Option(None, "--base-url", help="Base URL (for openai_compat or ollama)."),
) -> None:
    """Select the active LLM provider and optional default model/base URL."""
    from cloakagent.llm import SUPPORTED_BACKENDS
    from cloakagent.llm.settings import ProviderConfigStore

    chosen = backend.strip().lower()
    if chosen not in SUPPORTED_BACKENDS or chosen == "mock":
        _echo(f"Unknown backend {backend!r}.", style="red")
        raise typer.Exit(code=2)
    cfg = ProviderConfigStore().save_config(backend=chosen, model=model, base_url=base_url)
    _echo(f"Active provider set to {cfg['backend']}" + (f" ({model})" if model else ""), style="green")


@config_app.command("set-key")
def config_set_key(
    backend: str = typer.Argument(..., help="Provider name: groq, gemini, openai, openai_compat, anthropic"),
) -> None:
    """Encrypt and save an API key locally (prompted hidden; never a CLI arg)."""
    import getpass

    from cloakagent.llm.settings import ProviderConfigStore

    key = getpass.getpass(f"API key for {backend}: ").strip()
    if not key:
        _echo("No key entered; nothing saved.", style="yellow")
        raise typer.Exit(code=2)
    ProviderConfigStore().set_api_key(backend, key)
    _echo(f"Saved encrypted API key for {backend}.", style="green")


@config_app.command("delete-key")
def config_delete_key(
    backend: str = typer.Argument(..., help="Provider name."),
) -> None:
    """Remove a stored API key."""
    from cloakagent.llm.settings import ProviderConfigStore

    removed = ProviderConfigStore().delete_api_key(backend)
    _echo("Removed." if removed else "No stored key found for that provider.")


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
