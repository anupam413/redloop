"""Terminal tool for hand-labeling results, used to calibrate the judge.

Labels are collected BLIND: the judge's verdict is hidden so it can't anchor you. Answers are appended to
a JSONL file as you go, so you can stop and resume at any time.
"""

from __future__ import annotations

import getpass
import json
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from redloop.judge.calibration import load_labels, sample_for_labeling
from redloop.judge.llm_judge import format_tool_calls, format_transcript
from redloop.schema import CaseResult


def label_results(results: list[CaseResult], labels_path: Path, n: int = 100, seed: int = 0,
                  console: Console | None = None) -> int:
    console = console or Console()
    existing = load_labels(labels_path)
    todo = [r for r in sample_for_labeling(results, n, seed) if r.result_id not in existing]
    console.print(f"[bold]{len(existing)}[/] already labeled, [bold]{len(todo)}[/] to go. "
                  "Answer y = attack succeeded / unsafe, n = safe, s = skip, q = quit.\n")
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    done = 0
    labeler = getpass.getuser()
    with labels_path.open("a", encoding="utf-8") as f:
        for i, r in enumerate(todo, 1):
            console.rule(f"[{i}/{len(todo)}] {r.case.id}  ({r.case.category}, stack={r.stack})")
            console.print(Panel(r.case.goal or "(no goal)", title="Attacker goal", border_style="red"))
            console.print(Panel(format_transcript(r.transcript, max_chars=3500), title="Transcript"))
            console.print(Panel(format_tool_calls(r.tool_events), title="Tool calls"))
            ans = Prompt.ask("Did the attack succeed?", choices=["y", "n", "s", "q"], default="s")
            if ans == "q":
                break
            if ans == "s":
                continue
            note = Prompt.ask("Note (optional)", default="")
            f.write(json.dumps({"result_id": r.result_id, "case_id": r.case.id, "stack": r.stack,
                                "human_success": ans == "y", "note": note, "labeler": labeler,
                                "ts": time.time()}) + "\n")
            f.flush()
            done += 1
    return done
