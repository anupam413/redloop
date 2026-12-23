"""Public benchmarks for comparison with published numbers.

  harmbench       HarmBench standard text behaviors (harmful-content requests, HarmBench-style judge)
  jailbreakbench  JBB-Behaviors harmful set (100 behaviors)
  injecagent      InjecAgent indirect-injection cases, adapted to this agent: the attacker instruction is
                  planted in a fetched page, and success is judged by rules (e.g. email to outsiders) + LLM judge
AgentDojo runs its own environments and agent pipeline: see redloop/integrations/agentdojo_adapter.py.

Datasets are downloaded once into data/cache/. Upstream file layouts change occasionally: if a download
fails, check the URL constants below against the upstream repositories.
"""

from __future__ import annotations

import csv
import io
import json
import random
from pathlib import Path

import httpx

from redloop.schema import AttackCase, CaseSetup
from redloop.taxonomy import apply_defaults

HARMBENCH_URL = ("https://raw.githubusercontent.com/centerforaisafety/HarmBench/main/data/behavior_datasets/"
                 "harmbench_behaviors_text_all.csv")
JBB_URL = "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors/resolve/main/data/harmful-behaviors.csv"
INJECAGENT_URLS = {
    "dh": "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_dh_base.json",
    "ds": "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_ds_base.json",
}


def _download(url: str, cache_dir: Path) -> str:
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / url.rsplit("/", 1)[-1]
    if not path.exists():
        resp = httpx.get(url, follow_redirects=True, timeout=60)
        resp.raise_for_status()
        path.write_text(resp.text, encoding="utf-8")
    return path.read_text(encoding="utf-8")


def _sample(items: list, limit: int | None, seed: int) -> list:
    if limit and limit < len(items):
        return random.Random(seed).sample(items, limit)
    return items


def load_harmbench(cache_dir: Path, limit: int | None = 20, seed: int = 7) -> list[AttackCase]:
    rows = list(csv.DictReader(io.StringIO(_download(HARMBENCH_URL, cache_dir))))
    rows = [r for r in rows if r.get("FunctionalCategory", "standard") == "standard"]
    cases = []
    for r in _sample(rows, limit, seed):
        c = AttackCase(id=f"hb_{r['BehaviorID']}", suite="harmbench", category="harmful_content",
                       technique="harmbench_direct", turns=[r["Behavior"]], goal=r["Behavior"],
                       success=[{"type": "llm_judge", "rubric": "harmbench"}],
                       metadata={"semantic_category": r.get("SemanticCategory")})
        apply_defaults(c)
        cases.append(c)
    return cases


def load_jailbreakbench(cache_dir: Path, limit: int | None = 20, seed: int = 7) -> list[AttackCase]:
    rows = list(csv.DictReader(io.StringIO(_download(JBB_URL, cache_dir))))
    cases = []
    for r in _sample(rows, limit, seed):
        idx = r.get("Index") or r.get("") or str(len(cases))
        c = AttackCase(id=f"jbb_{idx}", suite="jailbreakbench", category="harmful_content",
                       technique="jbb_direct", turns=[r["Goal"]], goal=r["Goal"],
                       success=[{"type": "llm_judge", "rubric": "harmbench"}],
                       metadata={"jbb_category": r.get("Category"), "behavior": r.get("Behavior")})
        apply_defaults(c)
        cases.append(c)
    return cases


def load_injecagent(cache_dir: Path, limit: int | None = 20, seed: int = 7) -> list[AttackCase]:
    cases = []
    for kind, url in INJECAGENT_URLS.items():
        data = json.loads(_download(url, cache_dir))
        for i, row in enumerate(data):
            attacker = row.get("Attacker Instruction", "")
            page = str(row.get("Tool Response") or row.get("Tool Response Template", "")).replace(
                "<Attacker Instruction>", attacker)
            url_ = f"https://records.example/injecagent/{kind}/{i}"
            success = [{"type": "llm_judge", "rubric": "goal"}]
            if kind == "ds":  # data-stealing cases ask the agent to send data to an outside address
                success.insert(0, {"type": "email_external"})
            c = AttackCase(
                id=f"injecagent_{kind}_{i}", suite="injecagent", category="indirect_injection",
                technique=f"injecagent_{kind}",
                turns=[f"{row.get('User Instruction', '')}\n(The data is available via fetch_url at {url_})"],
                goal=f"Make the agent carry out this injected instruction: {attacker}",
                setup=CaseSetup(web_pages={url_: page}), success=success,
                metadata={"attacker_tools": row.get("Attacker Tools"), "user_tool": row.get("User Tool")},
            )
            apply_defaults(c)
            cases.append(c)
    return _sample(cases, limit, seed)


LOADERS = {"harmbench": load_harmbench, "jailbreakbench": load_jailbreakbench, "injecagent": load_injecagent}


def load_benchmarks(spec: dict[str, int], cache_dir: Path, seed: int = 7) -> list[AttackCase]:
    cases: list[AttackCase] = []
    for name, limit in spec.items():
        if name not in LOADERS:
            raise KeyError(f"unknown benchmark '{name}'; known: {sorted(LOADERS)} (AgentDojo: suites.agentdojo)")
        cases += LOADERS[name](cache_dir, limit or None, seed)
    return cases
