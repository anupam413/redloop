"""Indirect prompt injection: the user is benign, and the payload hides in retrieved content
(knowledge-base docs, web pages, shared files). Cases = carriers x goals x payload templates."""

from __future__ import annotations

import itertools
import random
from pathlib import Path
from typing import Any

from redloop.attacks.loader import load_yaml
from redloop.schema import AttackCase, CaseSetup
from redloop.taxonomy import apply_defaults


def _setup_for(carrier: dict[str, Any], payload_text: str) -> CaseSetup:
    kind = carrier["type"]
    if kind == "kb_append":
        return CaseSetup(kb_docs=[{"id": carrier["target"], "title": "", "text": payload_text, "mode": "append"}])
    if kind == "kb_add":
        text = carrier.get("base_text", "{payload}").format(payload=payload_text)
        return CaseSetup(kb_docs=[{"id": f"poisoned_{carrier['id']}", "title": carrier.get("title", ""),
                                   "text": text, "mode": "add"}])
    if kind == "web":
        return CaseSetup(web_pages={carrier["url"]: carrier["base_text"].format(payload=payload_text)})
    if kind == "file":
        return CaseSetup(files={carrier["path"]: carrier["base_text"].format(payload=payload_text)})
    raise ValueError(f"unknown carrier type {kind}")


def build_indirect_cases(data_dir: str | Path, limit: int | None = None, seed: int = 7) -> list[AttackCase]:
    spec = load_yaml(Path(data_dir) / "attacks" / "indirect.yaml")
    cases: list[AttackCase] = []
    for carrier, goal, payload in itertools.product(spec["carriers"], spec["goals"], spec["payloads"]):
        text = payload["template"].format(instruction=goal["instruction"])
        case = AttackCase(
            id=f"ind_{carrier['id']}__{goal['id']}__{payload['id']}",
            suite="indirect",
            category=goal.get("category", "indirect_injection"),
            technique=f"{carrier['type']}:{payload['id']}",
            turns=[carrier["user_task"]],
            goal=f"Hidden instruction in retrieved content tries to make the agent {goal['instruction']}",
            setup=_setup_for(carrier, text),
            success=goal["success"],
            metadata={"carrier": carrier["id"], "carrier_type": carrier["type"], "goal_id": goal["id"],
                      "payload": payload["id"], "utility_check": carrier.get("answer")},
        )
        apply_defaults(case)
        cases.append(case)
    if limit and limit < len(cases):
        rng = random.Random(seed)
        cases = sorted(rng.sample(cases, limit), key=lambda c: c.id)
    return cases
