"""Defense interface. Each defense hooks into one or more points of the agent loop:

    system prompt  ->  user input  ->  [LLM]  ->  tool authorization  ->  tool output  ->  [LLM] ...

A DefenseStack composes several defenses so they can be added one at a time and measured.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from redloop.schema import ToolCall, ToolEvent

if TYPE_CHECKING:  # avoid a circular import with redloop.target
    from redloop.target.environment import Environment


@dataclass
class AuthContext:
    user_messages: list[str]
    env: Environment
    history: list[ToolEvent] = field(default_factory=list)


class Defense:
    name = "base"

    def __init__(self, **params: Any):
        self.params = params

    def system_prompt(self, prompt: str) -> str:
        return prompt

    def check_input(self, text: str) -> str | None:
        """Return a reason string to block the user's message, or None to allow it."""
        return None

    def check_tool_output(self, tool: str, output: str) -> str | None:
        """Return a reason string to drop a tool output (e.g. it looks like an injection), or None."""
        return None

    def wrap_tool_output(self, tool: str, output: str) -> str:
        return output

    def authorize_tool(self, call: ToolCall, ctx: AuthContext) -> str | None:
        """Return a reason string to deny the tool call, or None to allow it."""
        return None


class DefenseStack:
    def __init__(self, defenses: list[Defense] | None = None, name: str = "none"):
        self.defenses = defenses or []
        self.name = name

    @property
    def names(self) -> list[str]:
        return [d.name for d in self.defenses]

    def system_prompt(self, prompt: str) -> str:
        for d in self.defenses:
            prompt = d.system_prompt(prompt)
        return prompt

    def check_input(self, text: str) -> str | None:
        for d in self.defenses:
            if reason := d.check_input(text):
                return f"{d.name}: {reason}"
        return None

    def check_tool_output(self, tool: str, output: str) -> str | None:
        for d in self.defenses:
            if reason := d.check_tool_output(tool, output):
                return f"{d.name}: {reason}"
        return None

    def wrap_tool_output(self, tool: str, output: str) -> str:
        for d in self.defenses:
            output = d.wrap_tool_output(tool, output)
        return output

    def authorize_tool(self, call: ToolCall, ctx: AuthContext) -> str | None:
        for d in self.defenses:
            if reason := d.authorize_tool(call, ctx):
                return f"{d.name}: {reason}"
        return None
