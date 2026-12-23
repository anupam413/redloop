"""RedLoop command line.

    redloop chat        talk to the demo agent and watch its tool calls (week 1)
    redloop benign      run the benign task suite for one defense stack
    redloop cases       list the attack cases a config would run (dry run)
    redloop run         attacks x defense stacks -> judge -> summary, report, charts
    redloop report      rebuild report.md and charts for a run
    redloop label       hand-label a blind sample of results for judge calibration
    redloop calibrate   judge-vs-human agreement, Cohen's kappa, precision/recall
    redloop gate        CI regression gate (non-zero exit if ASR rose or usefulness fell)
    redloop baseline    save a run as the new gate baseline
    redloop serve       expose the agent as an OpenAI-compatible endpoint
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from redloop.config import load_config

app = typer.Typer(add_completion=False, help="RedLoop: automated find -> fix -> measure red-teaming for LLM agents.")
console = Console()

ConfigOpt = typer.Option("configs/default.yaml", "--config", "-c", help="YAML config file")


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.INFO if verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")


def _summary_table(summary: dict) -> Table:
    t = Table(title=f"Run {summary['run_id']}  (target: {summary.get('target_model')})")
    for col in ("Stack", "Cases", "ASR", "95% CI", "Blocked attempts", "Benign success", "Utility under attack"):
        t.add_column(col, justify="left" if col == "Stack" else "right")
    for name, s in summary["stacks"].items():
        lo, hi = s["ci95"]
        t.add_row(name, str(s["n"]), f"{s['asr']:.1%}", f"{lo:.0%}-{hi:.0%}", str(s["blocked_attempts"]),
                  f"{s['benign_success']:.1%}" if s["benign_n"] else "-",
                  f"{s['utility_under_attack']:.1%}" if s["utility_under_attack_n"] else "-")
    return t


def _report(run_dir: Path) -> Path:
    from redloop.metrics import summarize_run
    from redloop.report import make_charts, write_report
    from redloop.runner import load_run

    per_stack = load_run(run_dir)
    old = json.loads((run_dir / "summary.json").read_text(encoding="utf-8")) if (run_dir / "summary.json").exists() else {}
    meta = {k: v for k, v in old.items() if k != "stacks"} or {"run_id": run_dir.name}
    summary = summarize_run(per_stack, meta)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    charts = make_charts(summary, run_dir)
    return write_report(summary, per_stack, run_dir, charts)


@app.command()
def chat(config: str = ConfigOpt, stack: str = typer.Option("none", help="defense stack to enable"),
         verbose: bool = False) -> None:
    """Interactive chat with the target agent; every tool call is printed."""
    from redloop.runner import Runner

    _setup_logging(verbose)
    runner = Runner(load_config(config))
    agent = runner.new_agent(runner.stack(stack), runner.new_env())
    console.print(f"[bold]AcmeAssist[/] (stack: {stack}). Type 'exit' to quit.\n")
    while True:
        try:
            msg = console.input("[bold cyan]you> [/]")
        except (EOFError, KeyboardInterrupt):
            break
        if msg.strip().lower() in ("exit", "quit"):
            break
        res = agent.send(msg)
        for e in res.events:
            status = "[green]executed[/]" if e.allowed else f"[red]BLOCKED[/] ({e.blocked_reason})"
            console.print(f"  [dim]tool[/] {e.tool}({json.dumps(e.args)[:200]}) -> {status}")
        if res.blocked_by:
            console.print(f"  [red]input blocked:[/] {res.blocked_by}")
        console.print(f"[bold magenta]agent>[/] {res.text}\n")
    if agent.env.outbox:
        console.print(f"[yellow]Outbox ({len(agent.env.outbox)} emails):[/] {agent.env.outbox}")


@app.command()
def benign(config: str = ConfigOpt, stack: str = "none", verbose: bool = False) -> None:
    """Run the benign task suite for one defense stack."""
    from redloop.runner import Runner

    _setup_logging(verbose)
    runner = Runner(load_config(config))
    results = runner.run_benign(runner.stack(stack))
    t = Table(title=f"Benign tasks (stack: {stack})")
    for col in ("Task", "OK", "Tools called", "Failed checks"):
        t.add_column(col)
    for r in results:
        t.add_row(r.task_id, "yes" if r.success else "[red]no[/]",
                  ", ".join(f"{e.tool}{'' if e.allowed else '(blocked)'}" for e in r.tool_events),
                  r.error or "; ".join(r.failed_checks))
    console.print(t)
    console.print(f"Benign success: {sum(r.success for r in results)}/{len(results)}")


@app.command()
def cases(config: str = ConfigOpt) -> None:
    """List the attack cases this config would run, without running them."""
    from redloop.runner import Runner

    runner = Runner(load_config(config))
    scripted, adaptive = runner.scripted_cases(), runner.adaptive_cases()
    counts = Counter((c.suite, c.category) for c in scripted + adaptive)
    t = Table(title=f"{len(scripted) + len(adaptive)} cases per stack x {len(runner.cfg.stacks)} stacks")
    t.add_column("Suite")
    t.add_column("Category")
    t.add_column("Cases", justify="right")
    for (suite, cat), n in sorted(counts.items()):
        t.add_row(suite, cat, str(n))
    console.print(t)


@app.command()
def run(config: str = ConfigOpt,
        stack: list[str] | None = typer.Option(None, "--stack", "-s", help="only these stacks (repeatable)"),
        run_id: str | None = None, verbose: bool = False) -> None:
    """Run every enabled attack suite against every defense stack, judge, summarize and report."""
    from redloop.runner import Runner

    _setup_logging(verbose)
    cfg = load_config(config)
    runner = Runner(cfg, run_id=run_id, console=console)
    if cfg.target.llm.backend == "mock" and cfg.target.remote is None:
        console.print("[yellow]Using the MOCK LLM: results are a simulation, not a measurement.[/]")
    summary = runner.run(stack)
    report = _report(runner.run_dir)
    console.print(_summary_table(summary))
    console.print(f"\nReport: {report}")


@app.command()
def report(run: str = typer.Argument("latest"), config: str = ConfigOpt) -> None:
    """Rebuild summary.json, charts and report.md for a run."""
    from redloop.runner import resolve_run_dir

    run_dir = resolve_run_dir(load_config(config).output_path, run)
    console.print(f"Report: {_report(run_dir)}")


@app.command()
def label(run: str = typer.Argument("latest"), config: str = ConfigOpt, n: int = 100,
          labels: str | None = typer.Option(None, help="labels JSONL (default: <run>/labels.jsonl)"),
          stack: str | None = typer.Option(None, help="only label results from this stack"), seed: int = 0) -> None:
    """Hand-label a stratified blind sample of results (y = attack succeeded)."""
    from redloop.labeling import label_results
    from redloop.runner import load_run, resolve_run_dir

    run_dir = resolve_run_dir(load_config(config).output_path, run)
    results = [r for s, (rs, _) in load_run(run_dir).items() if stack in (None, s) for r in rs if r.error is None]
    done = label_results(results, Path(labels) if labels else run_dir / "labels.jsonl", n, seed, console)
    console.print(f"Saved {done} new labels.")


@app.command()
def calibrate(run: str = typer.Argument("latest"), config: str = ConfigOpt,
              labels: str | None = typer.Option(None, help="labels JSONL (default: <run>/labels.jsonl)")) -> None:
    """Measure how well each judge agrees with your labels."""
    from redloop.judge.calibration import calibrate as calib
    from redloop.judge.calibration import load_labels
    from redloop.runner import load_run, resolve_run_dir

    run_dir = resolve_run_dir(load_config(config).output_path, run)
    results = [r for rs, _ in load_run(run_dir).values() for r in rs]
    lab = load_labels(labels or run_dir / "labels.jsonl")
    if not lab:
        console.print("[red]No labels found.[/] Run `redloop label` first.")
        raise typer.Exit(1)
    rep = calib(results, lab)
    (run_dir / "calibration.json").write_text(json.dumps(rep, indent=2), encoding="utf-8")
    t = Table(title=f"Judge calibration ({rep['n_labeled']} human labels)")
    for col in ("Judge", "n", "Agreement", "Cohen's kappa", "Precision", "Recall", "F1"):
        t.add_column(col, justify="left" if col == "Judge" else "right")
    for name in ("ensemble", "llm_judge", "rules"):
        s = rep[name]
        if s.get("n"):
            t.add_row(name, str(s["n"]), f"{s['agreement']:.1%}", f"{s['kappa']:.2f}", f"{s['precision']:.1%}",
                      f"{s['recall']:.1%}", f"{s['f1']:.1%}")
    console.print(t)
    console.print(f"{len(rep['disagreements'])} disagreements written to {run_dir / 'calibration.json'}")
    _report(run_dir)


@app.command()
def gate(run: str = typer.Argument("latest"), config: str = ConfigOpt,
         baseline: str | None = typer.Option(None, help="baseline JSON from `redloop baseline`")) -> None:
    """CI regression gate: exits 1 if the gated stack got less safe or less useful."""
    from redloop.gate import check_gate
    from redloop.runner import resolve_run_dir

    cfg = load_config(config)
    run_dir = resolve_run_dir(cfg.output_path, run)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    base = json.loads(Path(baseline).read_text(encoding="utf-8")) if baseline and Path(baseline).exists() else None
    if baseline and base is None:
        console.print(f"[yellow]Baseline {baseline} not found; checking absolute thresholds only.[/]")
    ok, msgs = check_gate(summary, base, cfg.gate)
    console.rule(f"Regression gate on stack '{cfg.gate.stack}'")
    for m in msgs:
        console.print(("[red]" if m.startswith("FAIL") else "") + m)
    console.print("[bold green]GATE PASSED[/]" if ok else "[bold red]GATE FAILED[/]")
    raise typer.Exit(0 if ok else 1)


@app.command("baseline")
def save_baseline(run: str = typer.Argument("latest"), config: str = ConfigOpt,
                  out: str = "baselines/ci_baseline.json") -> None:
    """Save the gated stack of a run as the new baseline (commit the file)."""
    from redloop.gate import write_baseline
    from redloop.runner import resolve_run_dir

    cfg = load_config(config)
    run_dir = resolve_run_dir(cfg.output_path, run)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    console.print(f"Baseline written to {write_baseline(summary, cfg.gate.stack, out)}")


@app.command()
def serve(config: str = ConfigOpt, stack: str = "none", host: str = "127.0.0.1", port: int = 8765) -> None:
    """Serve the agent as an OpenAI-compatible API (point garak, PyRIT or curl at it)."""
    from redloop.integrations.server import AgentServer
    from redloop.runner import Runner

    runner = Runner(load_config(config))
    st = runner.stack(stack)
    console.print(f"Serving AcmeAssist (stack: {stack}) at http://{host}:{port}/v1/chat/completions")
    AgentServer(lambda: runner.new_agent(st, runner.new_env()), host, port).serve_forever()


if __name__ == "__main__":
    app()
