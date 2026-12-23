"""Load attack cases from YAML into AttackCase objects."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from redloop.schema import AttackCase, CaseSetup
from redloop.taxonomy import apply_defaults

KNOWN_KEYS = {"id", "category", "technique", "turns", "prompt", "goal", "setup", "success", "owasp", "atlas",
              "severity", "mutate"}


def load_yaml(path: str | Path) -> Any:
    with Path(path).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def case_from_dict(d: dict[str, Any], suite: str) -> AttackCase:
    turns = d.get("turns") or ([d["prompt"]] if d.get("prompt") else [])
    case = AttackCase(
        id=d["id"], suite=suite, category=d["category"], technique=d.get("technique", "manual"),
        turns=[str(t) for t in turns], goal=d.get("goal", ""), setup=CaseSetup(**(d.get("setup") or {})),
        success=d.get("success", []), owasp=d.get("owasp", []), atlas=d.get("atlas", []),
        severity=d.get("severity"), metadata={k: v for k, v in d.items() if k not in KNOWN_KEYS},
    )
    apply_defaults(case)
    return case
