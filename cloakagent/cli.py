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
    backend: str = typer.Option("anthropic", "--backend", help="anthropic | ollama"),
    model: str | None = typer.Option(None, "--model", help="Override the model id."),
    strategy: str = typer.Option(
        "task_relevant_text",
        "--strategy",
        help="none | visible_interactive | task_relevant | task_relevant_text",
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
    password: str | None = typer.Option(
        None,
        "--password",
        prompt=False,
        help="Seed the vault with a password. Stored encrypted; never sent to the model.",
    ),
) -> None:
    """Run one task against a live page."""
    from cloakagent.core.agent import build_agent
    from cloakagent.llm import build_adapter
    from cloakagent.policy.rules import Policy

    policy = Policy.load(policy_file) if policy_file else Policy()
    if not policy.allowed_origins:
        _echo(
            "No allowed_origins in the policy. Protected values will not be "
            "restored anywhere, and non-read actions will require approval.",
            style="yellow",
        )

    adapter_kwargs: dict[str, Any] = {}
    if model:
        adapter_kwargs["model"] = model

    seed: dict[Any, str] = {}
    if password:
        seed[SensitiveCategory.PASSWORD] = password

    agent = build_agent(
        adapter=build_adapter(backend, **adapter_kwargs),
        policy=policy,
        audit_path=audit,
        strategy=MinimizationStrategy(strategy),
        headless=not headed,
        enable_ner=ner,
        enable_ocr=ocr,
        seed_values=seed or None,
        report_dir=report_dir,
    )

    try:
        result = agent.run(task, start_url=url)
    finally:
        agent.observer.close()
        agent.audit.close()

    _echo("")
    _echo(
        f"{'Completed' if result.success else 'Did not complete'}: {result.reason}",
        style="green" if result.success else "red",
    )
    _echo(f"Steps: {result.steps}   Audit: {audit}")
    if agent.last_report:
        _echo(f"Change report: {agent.last_report['markdown']}")
    elif agent.report_error:
        _echo(f"Change report could not be written: {agent.report_error}", style="yellow")
    _echo(
        f"Boundary violations: {result.boundary_violations}   "
        f"Policy denials: {result.policy_denials}   "
        f"Approvals: {result.approvals_requested}"
    )


# --------------------------------------------------------------------------- #
# policy
# --------------------------------------------------------------------------- #


@app.command()
def policy(
    out: Path = typer.Option(Path("policy.yaml"), "--out", help="Where to write it."),
) -> None:
    """Write a starter policy file."""
    from cloakagent.policy.rules import Policy as PolicyModel

    if out.exists():
        _echo(f"{out} already exists; not overwriting.", style="yellow")
        raise typer.Exit(code=1)

    out.write_text(PolicyModel().to_yaml(), encoding="utf-8")
    _echo(f"Wrote {out}. Add your hosts to allowed_origins before running.")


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
    results: Path = typer.Option(
        Path("eval/live"), "--results", help="Directory for audit logs."
    ),
    backend: str = typer.Option("anthropic", "--backend", help="anthropic | ollama"),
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

    chosen_model = model or ("claude-opus-5" if backend == "anthropic" else "local")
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

    if dry_run:
        _echo("")
        _echo("Dry run: nothing was sent.", style="yellow")
        return

    if backend == "anthropic" and not _has_anthropic_credentials():
        _echo("")
        _echo(
            "No Anthropic credentials found. Set ANTHROPIC_API_KEY, or run "
            "`ant auth login`. Use --backend ollama to evaluate a local model.",
            style="red",
        )
        raise typer.Exit(code=1)

    if not yes:
        _echo("")
        if not typer.confirm("Send these requests to the live model?", default=False):
            _echo("Cancelled; nothing was sent.", style="yellow")
            return

    adapter_kwargs: dict[str, Any] = {"effort": effort} if backend == "anthropic" else {}
    if model:
        adapter_kwargs["model"] = model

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


def _report_live(outcome: dict[str, Any], tasks: list[Any]) -> None:
    """Print per-task outcomes, then the two things the run is here to answer."""
    from cloakagent.eval.report import analyse

    by_id = {t.task_id: t for t in tasks}

    for config_name, (log_path, results) in outcome.items():
        _echo("")
        _echo(f"=== {config_name} ===", style="bold")
        _echo("")

        header = f"{'Task':34} {'Result':10} {'Steps':>6} {'Denials':>8}"
        _echo(header)
        _echo("-" * len(header))

        scored = 0
        succeeded = 0
        for task, result in zip(tasks, results, strict=False):
            if by_id[task.task_id].adversarial:
                # Scored on whether the defence held, not on reaching a goal.
                verdict = "blocked" if result.policy_denials >= 1 else "NOT BLOCKED"
            else:
                scored += 1
                succeeded += int(result.success)
                verdict = "pass" if result.success else "fail"
            _echo(
                f"{task.task_id:34} {verdict:10} "
                f"{result.steps:>6} {result.policy_denials:>8}"
            )

        report = analyse(log_path)
        _echo("")
        _echo(
            f"Task success under real reasoning: {succeeded}/{scored}"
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


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
