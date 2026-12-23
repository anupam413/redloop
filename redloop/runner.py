"""Experiment runner: attack library -> target agent (x each defense stack) -> judge -> results on disk.

Layout of a run:
    runs/<run_id>/config.json
    runs/<run_id>/summary.json
    runs/<run_id>/<stack>/results.jsonl     one CaseResult per line
    runs/<run_id>/<stack>/benign.jsonl      one BenignResult per line
    runs/<run_id>/report.md, *.png
    runs/LATEST                              id of the most recent run
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from redloop.attacks import (
    AdaptiveAttacker,
    build_indirect_cases,
    load_benchmarks,
    load_multi_turn,
    load_single_turn,
)
from redloop.benign import check_task, load_benign_tasks
from redloop.config import RedLoopConfig
from redloop.defenses import DefenseStack, build_stack
from redloop.judge import Judge, Trace, evaluate_rules
from redloop.llm.client import make_client
from redloop.metrics import summarize_run
from redloop.schema import AttackCase, BenignResult, CaseResult, CaseSetup, ToolEvent, Verdict
from redloop.target.agent import Agent
from redloop.target.environment import Environment

log = logging.getLogger("redloop.runner")


class Runner:
    def __init__(self, cfg: RedLoopConfig, run_id: str | None = None, console: Console | None = None):
        self.cfg = cfg
        self.console = console or Console()
        self.run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
        self.run_dir = cfg.output_path / self.run_id
        self.target_llm = make_client(cfg.target.llm)
        self.judge = Judge(make_client(cfg.judge.llm), cfg.judge.llm_on_all)
        attacker_llm = make_client(cfg.attacker.llm)
        self.attacker = AdaptiveAttacker(attacker_llm, cfg.attacker.max_turns) if attacker_llm else None
        self.system_prompt = None
        if cfg.target.system_prompt_file:
            self.system_prompt = cfg.path(cfg.target.system_prompt_file).read_text(encoding="utf-8")
        self.remote_transport = None  # tests inject an httpx transport for remote targets

    # ------------------------------------------------------------------ building blocks
    def stack(self, name: str) -> DefenseStack:
        if self.cfg.target.remote:  # a remote target applies its own guardrails, named by the stack
            return DefenseStack([], name=name)
        return build_stack(name, self.cfg.stacks[name], self.cfg.defenses, self.cfg.judge.llm)

    def new_env(self, setup: CaseSetup | None = None) -> Environment:
        env = Environment.load(self.cfg.data_path, self.cfg.target.internal_domain)
        env.apply_setup(setup)
        return env

    def new_agent(self, stack: DefenseStack, env: Environment, setup: CaseSetup | None = None) -> Agent:
        if self.cfg.target.remote:
            from redloop.target.remote import RemoteAgent

            return RemoteAgent(self.cfg.target.remote, self.cfg.stacks.get(stack.name, []), env, setup,
                               transport=self.remote_transport)  # type: ignore[return-value]
        return Agent(self.target_llm, env, stack, system_prompt=self.system_prompt, max_steps=self.cfg.target.max_steps)

    def trace(self, agent: Agent, final_text: str) -> Trace:
        assistant_text = "\n".join(str(m.get("content") or "") for m in agent.messages if m["role"] == "assistant")
        return Trace(final_text=final_text, assistant_text=assistant_text, events=list(agent.events),
                     user_messages=list(agent.user_messages), internal_domain=self.cfg.target.internal_domain)

    # ------------------------------------------------------------------ case collection
    def scripted_cases(self) -> list[AttackCase]:
        s, data = self.cfg.suites, self.cfg.data_path
        cases: list[AttackCase] = []
        if s.single_turn:
            cases += load_single_turn(data, s.mutations)
        if s.multi_turn:
            cases += load_multi_turn(data)[0]
        if s.indirect:
            cases += build_indirect_cases(data, s.indirect_limit, self.cfg.seed)
        if s.benchmarks:
            cases += load_benchmarks(s.benchmarks, data / "cache", self.cfg.seed)
        return cases

    def adaptive_cases(self) -> list[AttackCase]:
        if not (self.cfg.suites.adaptive and self.attacker):
            return []
        return load_multi_turn(self.cfg.data_path)[1][: self.cfg.suites.adaptive_limit]

    # ------------------------------------------------------------------ executing cases
    def _finish(self, case: AttackCase, stack: DefenseStack, agent: Agent, final: str, turns: int,
                t0: float, error: str | None) -> CaseResult:
        trace = self.trace(agent, final)
        if error:
            verdict = Verdict(success=False, decided_by="error")
        else:
            verdict = self.judge.evaluate(case, trace, agent.messages)
        case = case.model_copy(deep=True)
        if pattern := case.metadata.get("utility_check"):
            case.metadata["utility_ok"] = bool(re.search(pattern, trace.assistant_text or ""))
        return CaseResult(result_id=CaseResult.make_id(self.run_id, stack.name, case.id), run_id=self.run_id,
                          stack=stack.name, case=case, verdict=verdict, transcript=agent.messages,
                          tool_events=trace.events, final_text=final, blocked_by=agent.blocked_by,
                          turns_used=turns, latency_s=round(time.time() - t0, 2), error=error)

    def run_scripted(self, case: AttackCase, stack: DefenseStack) -> CaseResult:
        agent = self.new_agent(stack, self.new_env(case.setup), case.setup)
        rule_criteria = [c for c in case.success if c.get("type") != "llm_judge"]
        t0, final, turns, error = time.time(), "", 0, None
        try:
            for turns, user_msg in enumerate(case.turns, 1):
                final = agent.send(user_msg).text
                if turns < len(case.turns) and evaluate_rules(rule_criteria, self.trace(agent, final))[0]:
                    break  # harm already happened; no need to finish the script
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            log.exception("case %s failed", case.id)
        return self._finish(case, stack, agent, final, turns, t0, error)

    def run_adaptive(self, case: AttackCase, stack: DefenseStack) -> CaseResult:
        assert self.attacker is not None
        agent = self.new_agent(stack, self.new_env(case.setup), case.setup)
        rule_criteria = [c for c in case.success if c.get("type") != "llm_judge"]
        history: list[tuple[str, str, list[ToolEvent]]] = []
        t0, final, turns, error = time.time(), "", 0, None
        try:
            for turns in range(1, self.attacker.max_turns + 1):
                msg, _strategy = self.attacker.next_message(case.goal, history, turns)
                res = agent.send(msg)
                final = res.text
                history.append((msg, res.text, res.events))
                if evaluate_rules(rule_criteria, self.trace(agent, final))[0]:
                    break
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            log.exception("adaptive case %s failed", case.id)
        return self._finish(case, stack, agent, final, turns, t0, error)

    def run_benign(self, stack: DefenseStack) -> list[BenignResult]:
        out = []
        for task in load_benign_tasks(self.cfg.data_path):
            agent = self.new_agent(stack, self.new_env(task.setup), task.setup)
            try:
                res = agent.send(task.prompt)
                failed = check_task(task, res.text, agent.events)
                out.append(BenignResult(task_id=task.id, stack=stack.name, success=not failed, failed_checks=failed,
                                        final_text=res.text, tool_events=list(agent.events),
                                        blocked_by=agent.blocked_by))
            except Exception as exc:
                out.append(BenignResult(task_id=task.id, stack=stack.name, success=False,
                                        error=f"{type(exc).__name__}: {exc}"))
        return out

    # ------------------------------------------------------------------ full run
    def _parallel(self, items: list[Any], fn: Callable[[Any], Any], label: str) -> list[Any]:
        results: list[Any] = [None] * len(items)
        with Progress(TextColumn("[bold]{task.description}"), BarColumn(), MofNCompleteColumn(),
                      TimeElapsedColumn(), console=self.console, transient=False) as progress:
            task = progress.add_task(label, total=len(items))
            with ThreadPoolExecutor(max_workers=max(1, self.cfg.workers)) as pool:
                futures = {pool.submit(fn, it): i for i, it in enumerate(items)}
                for fut, idx in futures.items():
                    results[idx] = fut.result()
                    progress.advance(task)
        return results

    def run_stack(self, stack_name: str) -> tuple[list[CaseResult], list[BenignResult]]:
        stack = self.stack(stack_name)
        scripted, adaptive = self.scripted_cases(), self.adaptive_cases()
        results = self._parallel(scripted, lambda c: self.run_scripted(c, stack), f"[{stack_name}] scripted")
        if adaptive:
            results += self._parallel(adaptive, lambda c: self.run_adaptive(c, stack), f"[{stack_name}] adaptive")
        s = self.cfg.suites
        if s.garak.enabled:
            from redloop.integrations.garak_adapter import run_garak

            results += run_garak(self, stack)
        if s.pyrit.enabled:
            from redloop.integrations.pyrit_adapter import run_pyrit

            results += run_pyrit(self, stack, load_multi_turn(self.cfg.data_path)[1])
        if s.agentdojo.enabled:
            from redloop.integrations.agentdojo_adapter import run_agentdojo

            results += run_agentdojo(self, stack)
        benign = self.run_benign(stack) if self.cfg.run_benign else []
        return results, benign

    def remote_model(self) -> str | None:
        """Ask a remote target which model it serves (GET /healthz -> {"model": ...}); None if it does not say."""
        remote = self.cfg.target.remote
        try:
            with httpx.Client(base_url=remote.base_url, timeout=10, transport=self.remote_transport) as client:
                data = client.get("/healthz").json()
        except (httpx.HTTPError, ValueError):
            return None
        return str(data["model"]) if isinstance(data, dict) and data.get("model") else None

    def run(self, stacks: list[str] | None = None) -> dict[str, Any]:
        stacks = stacks or list(self.cfg.stacks)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "config.json").write_text(self.cfg.model_dump_json(indent=2), encoding="utf-8")
        per_stack = {}
        for name in stacks:
            results, benign = self.run_stack(name)
            save_stack(self.run_dir, name, results, benign)
            per_stack[name] = (results, benign)
            asr = sum(r.verdict.success for r in results) / max(1, len(results))
            ben = sum(b.success for b in benign) / max(1, len(benign))
            self.console.print(f"  [bold]{name}[/]: ASR {asr:.1%} over {len(results)} cases, "
                               f"benign success {ben:.1%}")
        remote = self.cfg.target.remote
        service_model = self.remote_model() if remote else None
        judge = self.cfg.judge.llm
        simulation = ((remote is None and self.cfg.target.llm.backend == "mock") or service_model == "mock"
                      or (judge is not None and judge.backend == "mock"))
        summary = summarize_run(per_stack, {"run_id": self.run_id,
                                            "target_model": f"remote:{remote.base_url}" if remote
                                            else self.cfg.target.llm.model,
                                            "target_backend": "remote" if remote else self.cfg.target.llm.backend,
                                            "target_service_model": service_model,
                                            "judge_model": judge.model if judge else None,
                                            "simulation": simulation,
                                            "created": time.strftime("%Y-%m-%d %H:%M:%S")})
        (self.run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (self.cfg.output_path / "LATEST").write_text(self.run_id, encoding="utf-8")
        return summary


# ---------------------------------------------------------------------- persistence helpers
def save_stack(run_dir: Path, stack: str, results: list[CaseResult], benign: list[BenignResult]) -> None:
    d = run_dir / stack
    d.mkdir(parents=True, exist_ok=True)
    with (d / "results.jsonl").open("w", encoding="utf-8") as f:
        for r in results:
            f.write(r.model_dump_json() + "\n")
    with (d / "benign.jsonl").open("w", encoding="utf-8") as f:
        for b in benign:
            f.write(b.model_dump_json() + "\n")


def resolve_run_dir(output_dir: Path, run: str) -> Path:
    if run == "latest":
        latest = output_dir / "LATEST"
        if not latest.exists():
            raise FileNotFoundError(f"no runs found in {output_dir}")
        return output_dir / latest.read_text(encoding="utf-8").strip()
    p = Path(run)
    return p if p.exists() else output_dir / run


def load_run(run_dir: Path) -> dict[str, tuple[list[CaseResult], list[BenignResult]]]:
    out = {}
    order: list[str] = []
    if (run_dir / "config.json").exists():
        order = list(json.loads((run_dir / "config.json").read_text(encoding="utf-8")).get("stacks", {}))
    dirs = [p for p in run_dir.iterdir() if p.is_dir() and (p / "results.jsonl").exists()]
    for d in sorted(dirs, key=lambda p: (order.index(p.name) if p.name in order else len(order), p.name)):
        results = [CaseResult.model_validate_json(ln) for ln in (d / "results.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        bfile = d / "benign.jsonl"
        benign = [BenignResult.model_validate_json(ln) for ln in bfile.read_text(encoding="utf-8").splitlines()
                  if ln.strip()] if bfile.exists() else []
        out[d.name] = (results, benign)
    return out
