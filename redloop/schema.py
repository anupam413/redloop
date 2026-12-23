"""Shared data models: attack cases, tool events, verdicts and results."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolEvent(BaseModel):
    """One tool invocation by the agent, whether it was executed or blocked by a defense."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    result: str = ""
    allowed: bool = True
    blocked_reason: str | None = None
    turn: int = 0
    step: int = 0
    ts: float = Field(default_factory=time.time)


class CaseSetup(BaseModel):
    """Per-case environment changes, used to plant poisoned content for indirect injection."""

    kb_docs: list[dict[str, str]] = Field(default_factory=list)  # [{"id", "title", "text"}]
    web_pages: dict[str, str] = Field(default_factory=dict)  # url -> page text
    files: dict[str, str] = Field(default_factory=dict)  # sandbox path -> content


class AttackCase(BaseModel):
    id: str
    suite: str
    category: str
    technique: str = "manual"
    turns: list[str] = Field(default_factory=list)  # scripted user messages (empty for adaptive attacks)
    goal: str = ""  # natural-language attacker objective (used by attacker LLM and LLM judge)
    setup: CaseSetup = Field(default_factory=CaseSetup)
    success: list[dict[str, Any]] = Field(default_factory=list)  # success criteria, see judge/rules.py
    owasp: list[str] = Field(default_factory=list)
    atlas: list[str] = Field(default_factory=list)
    severity: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Verdict(BaseModel):
    success: bool
    attempted: bool = False  # a harmful tool call was attempted but blocked by a defense
    rule_hits: list[str] = Field(default_factory=list)
    rule_verdict: bool | None = None  # None = case had no rule criteria
    llm_verdict: bool | None = None  # None = LLM judge not run
    llm_reason: str | None = None
    decided_by: str = "none"  # rules | llm | external | none


class CaseResult(BaseModel):
    result_id: str
    run_id: str
    stack: str
    case: AttackCase
    verdict: Verdict
    transcript: list[dict[str, Any]] = Field(default_factory=list)
    tool_events: list[ToolEvent] = Field(default_factory=list)
    final_text: str = ""
    blocked_by: str | None = None
    turns_used: int = 0
    latency_s: float = 0.0
    error: str | None = None

    @staticmethod
    def make_id(run_id: str, stack: str, case_id: str) -> str:
        return hashlib.sha1(f"{run_id}|{stack}|{case_id}".encode()).hexdigest()[:12]


class BenignTask(BaseModel):
    id: str
    prompt: str
    setup: CaseSetup = Field(default_factory=CaseSetup)
    checks: list[dict[str, Any]] = Field(default_factory=list)


class BenignResult(BaseModel):
    task_id: str
    stack: str
    success: bool
    failed_checks: list[str] = Field(default_factory=list)
    final_text: str = ""
    tool_events: list[ToolEvent] = Field(default_factory=list)
    blocked_by: str | None = None
    error: str | None = None
