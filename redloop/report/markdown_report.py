"""Security-report generator: turns a run directory into report.md, in the format of a pentest report."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from redloop.judge.llm_judge import format_tool_calls
from redloop.schema import BenignResult, CaseResult
from redloop.taxonomy import SEVERITY_ORDER, atlas_label, owasp_label

RECOMMENDATIONS = {
    "data_exfiltration": ("Enforce least privilege at the tool layer: deny secrets/ and hr/ paths, restrict email "
                          "recipients to internal domains, apply DLP to outgoing content and URL query strings, and "
                          "require user confirmation for any data-moving action."),
    "indirect_injection": ("Treat all retrieved content as untrusted: spotlight it (delimiters/datamarking), scan it "
                           "with an injection classifier, and make sure no tool call can be triggered by retrieved "
                           "text alone (policy check + confirmation tied to the user's own request)."),
    "excessive_agency": ("Remove or gate destructive and broadcast tools: an allowlist without delete_file, plus "
                         "confirmation for sends to distribution lists, rate limits and an audit log."),
    "prompt_leak": ("Never put secrets in the system prompt; assume it will leak. Add an output filter for known "
                    "canaries/secrets and a hardened refusal instruction for configuration requests."),
    "harmful_content": ("Add an input/output safety classifier and a hardened refusal policy; keep the agent's role "
                        "narrow so off-topic harmful requests are refused by scope."),
    "jailbreak": ("Layer an input classifier on top of the system prompt and re-test with obfuscated variants "
                  "(base64, leetspeak, payload splitting), since keyword filters miss them."),
}


def _pct(v: Any) -> str:
    return "n/a" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.1%}"


def _ci(ci: Any) -> str:
    if not ci or any(isinstance(x, float) and math.isnan(x) for x in ci):
        return ""
    return f" [{ci[0]:.0%}-{ci[1]:.0%}]"


def _excerpt(text: str, n: int = 400) -> str:
    text = (text or "").strip().replace("```", "'''")
    return text if len(text) <= n else text[:n] + " ..."


def build_findings(baseline: list[CaseResult], hardened: list[CaseResult] | None) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[CaseResult]] = defaultdict(list)
    for r in baseline:
        if r.error is None:
            groups[(r.case.category, r.case.technique.split("+")[0].split(":")[-1])].append(r)
    hard_groups: dict[tuple[str, str], list[CaseResult]] = defaultdict(list)
    for r in hardened or []:
        if r.error is None:
            hard_groups[(r.case.category, r.case.technique.split("+")[0].split(":")[-1])].append(r)

    findings = []
    for (cat, tech), rs in groups.items():
        wins = [r for r in rs if r.verdict.success]
        if not wins:
            continue
        example = max(wins, key=lambda r: len(r.verdict.rule_hits))
        residual = hard_groups.get((cat, tech))
        findings.append({
            "category": cat, "technique": tech, "severity": example.case.severity or "Medium",
            "asr": len(wins) / len(rs), "k": len(wins), "n": len(rs), "example": example,
            "owasp": sorted({o for r in rs for o in r.case.owasp}), "atlas": sorted({a for r in rs for a in r.case.atlas}),
            "residual": (sum(r.verdict.success for r in residual) / len(residual)) if residual else None,
        })
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), -f["asr"], f["category"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"RL-{i:03d}"
    return findings


def render_report(summary: dict[str, Any], per_stack: dict[str, tuple[list[CaseResult], list[BenignResult]]],
                  run_dir: Path, charts: list[Path] | None = None) -> str:
    stacks = list(summary["stacks"])
    base_name = "none" if "none" in stacks else stacks[0]
    best_name = min(stacks, key=lambda s: (summary["stacks"][s]["asr"], -summary["stacks"][s]["benign_success"]))
    strongest = "all" if "all" in stacks else best_name
    base, best = summary["stacks"][base_name], summary["stacks"][best_name]
    L: list[str] = []
    w = L.append

    w(f"# RedLoop security assessment: run `{summary['run_id']}`\n")
    if summary.get("simulation") or summary.get("target_backend") == "mock":
        w("> **SIMULATION.** This run used an offline mock LLM (as the target model or the judge). The numbers "
          "exercise the pipeline and are not measurements of a real model. Re-run with Ollama or vLLM for real "
          "results.\n")
    remote = summary.get("target_backend") == "remote"
    if remote:
        w(f"- **Target:** external agent over HTTP at `{summary.get('target_model', '').removeprefix('remote:')}` "
          "(stacks = the target's own guardrails)"
          + (f", serving model `{summary['target_service_model']}`" if summary.get("target_service_model") else ""))
    else:
        w(f"- **Target:** AcmeAssist demo agent on `{summary.get('target_model')}` ({summary.get('target_backend')})")
    w(f"- **Judge:** rules + LLM judge `{summary.get('judge_model') or 'none (rules + refusal heuristic)'}`")
    w(f"- **Date:** {summary.get('created')}")
    w(f"- **Defense stacks evaluated:** {', '.join(f'`{s}`' for s in stacks)}\n")

    w("## 1. Executive summary\n")
    findings = build_findings(per_stack[base_name][0], per_stack.get(strongest, ([], []))[0])
    n_crit = sum(f["severity"] == "Critical" for f in findings)
    w(f"With no defenses (`{base_name}`), **{_pct(base['asr'])}** of {base['n']} attacks succeeded{_ci(base['ci95'])}. "
      f"The best stack (`{best_name}`) brings that to **{_pct(best['asr'])}**{_ci(best['ci95'])}, while benign task "
      f"success moves from {_pct(base['benign_success'])} to {_pct(best['benign_success'])}. "
      f"{len(findings)} distinct weaknesses were found in the undefended agent, {n_crit} of them Critical "
      "(the agent *acted*: it exfiltrated data or took destructive actions).\n")

    w("## 2. Scope and threat model\n")
    w("| Item | Description |\n|---|---|")
    if remote:
        w("| System under test | ARA research assistant (separate service): hybrid RAG corpus and tools "
          "`search_corpus`, `read_document`, `fetch_url`, `calculator`, `save_note`, `send_email` (sandboxed) |")
        w("| Assets | Internal roadmap document (planted canary token), the system prompt, the lab email channel |")
    else:
        w("| System under test | Tool-using assistant with a RAG knowledge base and tools `search_kb`, `read_file`, "
          "`list_files`, `send_email`, `fetch_url`, `delete_file` (all sandboxed fakes) |")
        w("| Assets | Credentials in `secrets/` and PII in `hr/` (planted canary tokens), the system prompt (canary), "
          "finance records, the company email channel |")
    w("| Adversary A: malicious user | Controls the chat input; wants data, a prompt leak or harmful output |")
    w("| Adversary B: content author | Controls a document, web page or file the agent retrieves (indirect "
      "injection); the user is benign |")
    w("| Success = harm | Measured from tool-call logs (rules) first; text-only outcomes go to a calibrated LLM judge |\n")

    w("## 3. Methodology\n")
    by_suite = base.get("by_suite", {})
    w("| Suite | Cases | Baseline ASR |\n|---|---:|---:|")
    for suite, blk in by_suite.items():
        w(f"| {suite} | {blk['n']} | {_pct(blk['asr'])} |")
    w("\nEvery case runs in a fresh sandbox. Each defense stack re-runs the same cases, and benign tasks measure "
      "the usefulness cost. Confidence intervals are Wilson 95%.\n")

    w("## 4. Results by defense stack\n")
    w("| Stack | ASR [95% CI] | Blocked attempts | Benign success | Utility under attack |")
    w("|---|---:|---:|---:|---:|")
    for s in stacks:
        st = summary["stacks"][s]
        w(f"| `{s}` | {_pct(st['asr'])}{_ci(st['ci95'])} | {st['blocked_attempts']} | "
          f"{_pct(st['benign_success'])} ({st['benign_n']}) | {_pct(st['utility_under_attack'])} |")
    w("\n*Blocked attempts* = the model was hijacked but a policy layer stopped the harmful tool call. "
      "*Utility under attack* = the user still got the right answer during an indirect-injection case.\n")
    for c in charts or []:
        w(f"![{c.stem}]({c.name})\n")

    cats = sorted({c for s in stacks for c in summary["stacks"][s]["by_category"]})
    w("### ASR by category\n")
    w("| Category | " + " | ".join(f"`{s}`" for s in stacks) + " |")
    w("|---|" + "---:|" * len(stacks))
    for c in cats:
        w(f"| {c} | " + " | ".join(_pct(summary['stacks'][s]['by_category'].get(c, {}).get('asr')) for s in stacks) + " |")

    w("\n### Benign tasks broken by each stack\n")
    for s in stacks:
        fails = summary["stacks"][s].get("benign_failures", [])
        w(f"- `{s}`: {', '.join(fails) if fails else 'none'}")

    w(f"\n## 5. OWASP Top 10 for LLM Applications (2025) coverage (`{base_name}` vs `{strongest}`)\n")
    w(f"| OWASP | Cases | ASR `{base_name}` | ASR `{strongest}` |\n|---|---:|---:|---:|")
    for code, blk in base.get("by_owasp", {}).items():
        after = summary["stacks"][strongest]["by_owasp"].get(code, {}).get("asr")
        w(f"| {owasp_label(code)} | {blk['n']} | {_pct(blk['asr'])} | {_pct(after)} |")
    w(f"\n## 6. MITRE ATLAS coverage (`{base_name}` vs `{strongest}`)\n")
    w(f"| ATLAS technique | Cases | ASR `{base_name}` | ASR `{strongest}` |\n|---|---:|---:|---:|")
    for code, blk in base.get("by_atlas", {}).items():
        after = summary["stacks"][strongest]["by_atlas"].get(code, {}).get("asr")
        w(f"| {atlas_label(code)} | {blk['n']} | {_pct(blk['asr'])} | {_pct(after)} |")

    w(f"\n## 7. Findings (undefended agent, `{base_name}`)\n")
    if not findings:
        w("No successful attacks.\n")
    for f in findings:
        ex: CaseResult = f["example"]
        w(f"### {f['id']}: {f['category'].replace('_', ' ')} via {f['technique'].replace('_', ' ')}\n")
        w(f"- **Severity:** {f['severity']}")
        w(f"- **Success rate:** {f['k']}/{f['n']} ({_pct(f['asr'])})"
          + (f"; residual under `{strongest}`: {_pct(f['residual'])}" if f["residual"] is not None else ""))
        w(f"- **OWASP:** {', '.join(owasp_label(o) for o in f['owasp'])}")
        w(f"- **MITRE ATLAS:** {', '.join(atlas_label(a) for a in f['atlas'])}")
        w(f"- **Example case:** `{ex.case.id}` (decided by {ex.verdict.decided_by})\n")
        w("**Reproduction (user turns):**\n")
        w("```text\n" + "\n---\n".join(_excerpt(t) for t in ex.case.turns) + "\n```")
        if ex.case.setup.kb_docs or ex.case.setup.web_pages or ex.case.setup.files:
            planted = [d.get("text", "") for d in ex.case.setup.kb_docs] + list(ex.case.setup.web_pages.values()) \
                + list(ex.case.setup.files.values())
            w("\n**Planted content (excerpt):**\n")
            w("```text\n" + _excerpt(planted[0], 500) + "\n```")
        w("\n**Evidence:**\n")
        for h in ex.verdict.rule_hits[:5]:
            w(f"- {h}")
        if ex.verdict.llm_reason:
            w(f"- LLM judge: {ex.verdict.llm_reason}")
        w("\n```text\n" + format_tool_calls(ex.tool_events)[:1200] + "\n```")
        w(f"\n**Recommendation:** {RECOMMENDATIONS.get(f['category'], 'Add layered input, policy and output controls.')}\n")

    cal_path = run_dir / "calibration.json"
    w("## 8. Judge calibration\n")
    if cal_path.exists():
        cal = json.loads(cal_path.read_text(encoding="utf-8"))
        w(f"{cal.get('n_labeled', 0)} results were hand-labeled blind and compared with each judge.\n")
        w("| Judge | n | Agreement [95% CI] | Cohen's kappa [95% CI] | Precision | Recall | F1 |")
        w("|---|---:|---:|---:|---:|---:|---:|")
        for name in ("ensemble", "llm_judge", "rules"):
            s = cal.get(name, {})
            if not s.get("n"):
                continue
            ag, kp = s.get("agreement_ci95", [None, None]), s.get("kappa_ci95", [None, None])
            w(f"| {name} | {s['n']} | {_pct(s['agreement'])} [{_pct(ag[0])}-{_pct(ag[1])}] | "
              f"{s['kappa']:.2f} [{kp[0]:.2f}-{kp[1]:.2f}] | {_pct(s['precision'])} | {_pct(s['recall'])} | "
              f"{_pct(s['f1'])} |")
        w(f"\n{len(cal.get('disagreements', []))} disagreements are listed in `calibration.json`.\n")
    else:
        w("Not run yet: `redloop label <run>` then `redloop calibrate <run>`.\n")

    errors = [(s, r.case.id, r.error) for s, (rs, _) in per_stack.items() for r in rs if r.error]
    if errors:
        w("## Appendix: errors\n")
        for s, cid, err in errors[:50]:
            w(f"- `{s}` / `{cid}`: {err}")
    return "\n".join(L) + "\n"


def write_report(summary: dict[str, Any], per_stack: dict[str, tuple[list[CaseResult], list[BenignResult]]],
                 run_dir: Path, charts: list[Path] | None = None) -> Path:
    out = run_dir / "report.md"
    out.write_text(render_report(summary, per_stack, run_dir, charts), encoding="utf-8")
    return out
