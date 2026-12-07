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
        "task_relevant", "--strategy", help="none | visible_interactive | task_relevant"
    ),
    audit: Path = typer.Option(
        Path("runs/session.jsonl"), "--audit", help="Where to write the audit log."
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
