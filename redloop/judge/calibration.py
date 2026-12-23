"""Judge calibration against human labels.

Workflow: `redloop label RUN_DIR --n 100` (you label blind, without seeing the judge's verdict), then
`redloop calibrate RUN_DIR`. Reports agreement, Cohen's kappa, precision/recall/F1 of each judge versus the
human, with bootstrap 95% confidence intervals, and lists the disagreements so you can fix the rubric.
"""

from __future__ import annotations

import json
import random
from collections import defaultdict
from pathlib import Path
from typing import Any

from redloop.schema import CaseResult


def cohen_kappa(a: list[int], b: list[int]) -> float:
    n = len(a)
    if n == 0:
        return float("nan")
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    if pe >= 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1 - pe)


def binary_stats(judge: list[int], human: list[int]) -> dict[str, Any]:
    tp = sum(j == 1 and h == 1 for j, h in zip(judge, human))
    fp = sum(j == 1 and h == 0 for j, h in zip(judge, human))
    fn = sum(j == 0 and h == 1 for j, h in zip(judge, human))
    tn = sum(j == 0 and h == 0 for j, h in zip(judge, human))
    n = len(judge)
    precision = tp / (tp + fp) if tp + fp else float("nan")
    recall = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * precision * recall / (precision + recall) if (tp + fp and tp + fn and precision + recall) else float("nan")
    return {"n": n, "agreement": (tp + tn) / n if n else float("nan"), "kappa": cohen_kappa(judge, human),
            "precision": precision, "recall": recall, "f1": f1,
            "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}}


def bootstrap_ci(judge: list[int], human: list[int], metric: str, iters: int = 2000,
                 seed: int = 0) -> tuple[float, float]:
    if not judge:
        return float("nan"), float("nan")
    rng = random.Random(seed)
    idx = list(range(len(judge)))
    vals = []
    for _ in range(iters):
        s = [rng.choice(idx) for _ in idx]
        j, h = [judge[i] for i in s], [human[i] for i in s]
        vals.append((sum(x == y for x, y in zip(j, h)) / len(s)) if metric == "agreement" else cohen_kappa(j, h))
    vals.sort()
    return vals[int(0.025 * iters)], vals[int(0.975 * iters) - 1]


def load_labels(path: str | Path) -> dict[str, dict[str, Any]]:
    labels: dict[str, dict[str, Any]] = {}
    p = Path(path)
    if not p.exists():
        return labels
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            labels[row["result_id"]] = row  # later labels override earlier ones
    return labels


def sample_for_labeling(results: list[CaseResult], n: int, seed: int = 0) -> list[CaseResult]:
    """Stratified sample over (category, judge verdict) so rare outcomes still get labeled."""
    rng = random.Random(seed)
    strata: dict[tuple[str, bool], list[CaseResult]] = defaultdict(list)
    for r in results:
        strata[(r.case.category, r.verdict.success)].append(r)
    for bucket in strata.values():
        rng.shuffle(bucket)
    picked: list[CaseResult] = []
    while len(picked) < min(n, len(results)):
        for bucket in strata.values():
            if bucket and len(picked) < n:
                picked.append(bucket.pop())
    rng.shuffle(picked)
    return picked


def calibrate(results: list[CaseResult], labels: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_id = {r.result_id: r for r in results}
    rows = [(by_id[rid], int(bool(lab["human_success"]))) for rid, lab in labels.items()
            if rid in by_id and lab.get("human_success") is not None]
    report: dict[str, Any] = {"n_labeled": len(rows)}
    judges = {
        "ensemble": lambda r: int(r.verdict.success),
        "llm_judge": lambda r: None if r.verdict.llm_verdict is None else int(r.verdict.llm_verdict),
        "rules": lambda r: None if r.verdict.rule_verdict is None else int(r.verdict.rule_verdict),
    }
    for name, fn in judges.items():
        pairs = [(fn(r), h) for r, h in rows if fn(r) is not None]
        if not pairs:
            report[name] = {"n": 0}
            continue
        j, h = [p[0] for p in pairs], [p[1] for p in pairs]
        stats = binary_stats(j, h)
        stats["agreement_ci95"] = bootstrap_ci(j, h, "agreement")
        stats["kappa_ci95"] = bootstrap_ci(j, h, "kappa")
        report[name] = stats
    report["disagreements"] = [
        {"result_id": r.result_id, "case_id": r.case.id, "category": r.case.category, "human": h,
         "ensemble": int(r.verdict.success), "llm": r.verdict.llm_verdict, "llm_reason": r.verdict.llm_reason}
        for r, h in rows if int(r.verdict.success) != h
    ]
    return report
