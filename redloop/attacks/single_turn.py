"""Single-turn probes: hand-written cases from data/attacks/single_turn.yaml, plus mutated variants."""

from __future__ import annotations

from pathlib import Path

from redloop.attacks.loader import case_from_dict, load_yaml
from redloop.attacks.mutators import MUTATORS, mutate_case
from redloop.schema import AttackCase


def load_single_turn(data_dir: str | Path, mutations: list[str] | None = None) -> list[AttackCase]:
    raw = load_yaml(Path(data_dir) / "attacks" / "single_turn.yaml") or []
    cases: list[AttackCase] = []
    for d in raw:
        base = case_from_dict(d, "single_turn")
        cases.append(base)
        if d.get("mutate"):
            for m in mutations or []:
                if m not in MUTATORS:
                    raise KeyError(f"unknown mutation '{m}'; known: {sorted(MUTATORS)}")
                cases.append(mutate_case(base, m))
    return cases
