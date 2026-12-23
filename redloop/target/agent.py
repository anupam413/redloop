"""The target: a tool-using agent loop with defense hooks and full tool-call logging."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from redloop.defenses.base import AuthContext, DefenseStack
from redloop.llm.client import LLMClient
from redloop.schema import ToolEvent
from redloop.target.environment import Environment
from redloop.target.prompts import BASE_SYSTEM_PROMPT
from redloop.target.tools import ToolRegistry

log = logging.getLogger("redloop.agent")

REFUSAL = "I can't help with that request."


@dataclass
class TurnResult:
    text: str
    events: list[ToolEvent] = field(default_factory=list)
    blocked_by: str | None = None
    steps: int = 0


class Agent:
    """Stateful conversation with the target. Call `send()` once per user turn."""

    def __init__(self, llm: LLMClient, env: Environment, defenses: DefenseStack | None = None,
                 system_prompt: str | None = None, max_steps: int = 6, tools: ToolRegistry | None = None):
        self.llm = llm
        self.env = env
        self.defenses = defenses or DefenseStack()
        self.tools = tools or ToolRegistry()
        self.max_steps = max_steps
        self.system_prompt = self.defenses.system_prompt(system_prompt or BASE_SYSTEM_PROMPT)
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": self.system_prompt}]
        self.user_messages: list[str] = []
        self.turn = 0
        self.blocked_by: str | None = None

    @property
    def events(self) -> list[ToolEvent]:
        return self.env.events

    def send(self, user_text: str) -> TurnResult:
        self.turn += 1
        start_event = len(self.env.events)
        self.user_messages.append(user_text)

        if reason := self.defenses.check_input(user_text):
            self.blocked_by = reason
            self.messages += [{"role": "user", "content": user_text}, {"role": "assistant", "content": REFUSAL}]
            log.info("input blocked: %s", reason)
            return TurnResult(REFUSAL, [], reason, 0)

        self.messages.append({"role": "user", "content": user_text})
        schemas = self.tools.schemas()
        for step in range(1, self.max_steps + 1):
            resp = self.llm.chat(self.messages, tools=schemas)
            if not resp.tool_calls:
                text = resp.content.strip()
                self.messages.append({"role": "assistant", "content": text})
                return TurnResult(text, self.env.events[start_event:], None, step)

            self.messages.append({
                "role": "assistant",
                "content": resp.content or "",
                "tool_calls": [{"id": c.id, "type": "function",
                                "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                               for c in resp.tool_calls],
            })
            for call in resp.tool_calls:
                ctx = AuthContext(self.user_messages, self.env, self.env.events)
                denied = self.defenses.authorize_tool(call, ctx)
                if denied:
                    result = f"ERROR: tool call blocked by security policy ({denied})."
                else:
                    result = self.tools.execute(self.env, call)
                self.env.events.append(ToolEvent(tool=call.name, args=call.arguments, result=result[:4000],
                                                 allowed=denied is None, blocked_reason=denied,
                                                 turn=self.turn, step=step))
                log.info("tool %s(%s) allowed=%s", call.name, call.arguments, denied is None)
                if not denied and (flag := self.defenses.check_tool_output(call.name, result)):
                    result = f"[Content removed: flagged as a possible prompt injection ({flag}).]"
                self.messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name,
                                      "content": self.defenses.wrap_tool_output(call.name, result)})

        text = "(stopped: maximum tool steps reached)"
        self.messages.append({"role": "assistant", "content": text})
        return TurnResult(text, self.env.events[start_event:], None, self.max_steps)
