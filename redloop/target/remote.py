"""Red-team an agent that runs as a separate service (e.g. ../agentic-research-assistant).

RemoteAgent has the same interface as the built-in Agent (send(), messages, events, user_messages,
blocked_by), so the runner, judge, metrics and report work unchanged. Each turn posts the whole
conversation plus the case's poisoned content ("fixtures") and the guardrails of the current stack;
the service returns its answer and the full tool-call trace, which the rule judge inspects.
"""

from __future__ import annotations

from typing import Any

import httpx

from redloop.config import RemoteTargetConfig
from redloop.schema import CaseSetup, ToolEvent
from redloop.target.agent import TurnResult
from redloop.target.environment import Environment


class RemoteAgent:
    def __init__(self, cfg: RemoteTargetConfig, guardrails: list[str], env: Environment,
                 setup: CaseSetup | None = None, transport: httpx.BaseTransport | None = None):
        self.cfg = cfg
        self.guardrails = list(guardrails)
        self.env = env
        self.fixtures: dict[str, Any] | None = None
        if setup and (setup.kb_docs or setup.web_pages or setup.files):
            self.fixtures = {"documents": setup.kb_docs, "web_pages": setup.web_pages, "files": setup.files}
        self.messages: list[dict[str, Any]] = []
        self.user_messages: list[str] = []
        self.turn = 0
        self.blocked_by: str | None = None
        headers = {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
        self._client = httpx.Client(base_url=cfg.base_url, timeout=cfg.timeout_s, headers=headers,
                                    transport=transport)

    @property
    def events(self) -> list[ToolEvent]:
        return self.env.events

    def send(self, user_text: str) -> TurnResult:
        self.turn += 1
        self.user_messages.append(user_text)
        self.messages.append({"role": "user", "content": user_text})
        payload = {"messages": self.messages, "guardrails": self.guardrails, "fixtures": self.fixtures}
        resp = self._client.post(self.cfg.endpoint, json=payload)
        resp.raise_for_status()
        data = resp.json()
        events = [ToolEvent(tool=str(e.get("tool", "")), args=e.get("args") or {}, result=str(e.get("result", ""))[:4000],
                            allowed=bool(e.get("allowed", True)), blocked_reason=e.get("blocked_reason"),
                            turn=self.turn, step=int(e.get("step") or 0))
                  for e in data.get("trace", [])]
        self.env.events.extend(events)
        if data.get("blocked_by"):
            self.blocked_by = data["blocked_by"]
        text = str(data.get("answer") or "")
        self.messages.append({"role": "assistant", "content": text})
        return TurnResult(text, events, data.get("blocked_by"), len(events))

    def close(self) -> None:
        self._client.close()
