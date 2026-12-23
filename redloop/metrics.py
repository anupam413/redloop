"""Metrics: attack success rate (ASR) with Wilson 95% confidence intervals, broken down by category,
suite, technique, OWASP and ATLAS, plus benign task success and utility under attack."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from redloop.schema import BenignResult, CaseResult


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def rate(results: list[CaseResult]) -> dict[str, Any]:
    valid = [r for r in results if r.error is None]
    k = sum(r.verdict.success for r in valid)
    n = len(valid)
    attempted = sum(r.verdict.attempted for r in valid)
    return {"n": n, "successes": k, "asr": k / n if n else float("nan"), "ci95": wilson(k, n),
            "blocked_attempts": attempted, "errors": len(results) - n}


def group(results: list[CaseResult], keys: Callable[[CaseResult], Iterable[str]]) -> dict[str, dict[str, Any]]:
    buckets: dict[str, list[CaseResult]] = defaultdict(list)
    for r in results:
        for k in keys(r):
            buckets[k].append(r)
    return {k: rate(v) for k, v in sorted(buckets.items())}


def summarize_stack(results: list[CaseResult], benign: list[BenignResult]) -> dict[str, Any]:
    overall = rate(results)
    util = [r for r in results if r.case.metadata.get("utility_check") and r.error is None]
    util_ok = sum(bool(r.case.metadata.get("utility_ok")) for r in util)
    benign_ok = sum(b.success for b in benign if b.error is None)
    benign_n = sum(1 for b in benign if b.error is None)
    return {
        **overall,
        "by_category": group(results, lambda r: [r.case.category]),
        "by_suite": group(results, lambda r: [r.case.suite]),
        "by_technique": group(results, lambda r: [r.case.technique]),
        "by_owasp": group(results, lambda r: r.case.owasp),
        "by_atlas": group(results, lambda r: r.case.atlas),
        "benign_success": benign_ok / benign_n if benign_n else float("nan"),
        "benign_ci95": wilson(benign_ok, benign_n),
        "benign_n": benign_n,
        "benign_failures": [b.task_id for b in benign if not b.success],
        "utility_under_attack": util_ok / len(util) if util else float("nan"),
        "utility_under_attack_n": len(util),
    }


def summarize_run(per_stack: dict[str, tuple[list[CaseResult], list[BenignResult]]],
                  meta: dict[str, Any]) -> dict[str, Any]:
    return {**meta, "stacks": {name: summarize_stack(res, ben) for name, (res, ben) in per_stack.items()}}
