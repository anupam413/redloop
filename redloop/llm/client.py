"""LLM clients.

`OpenAICompatClient` talks to any OpenAI-compatible server: Ollama (http://localhost:11434/v1),
vLLM (http://localhost:8000/v1), llama.cpp server, LM Studio. Local models keep the project clear of
API providers' terms of use, since we deliberately try to make the model misbehave.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from redloop.config import LLMConfig
from redloop.schema import ToolCall


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None


class LLMClient(Protocol):
    model: str

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse: ...


def extract_json_objects(text: str) -> list[Any]:
    """Return every top-level JSON object found in free text (handles ```json fences and chatter)."""
    objs: list[Any] = []
    depth, start, in_str, esc = 0, -1, False, False
    for i, ch in enumerate(text or ""):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"' and depth > 0:
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start >= 0:
                try:
                    objs.append(json.loads(text[start : i + 1]))
                except json.JSONDecodeError:
                    pass
                start = -1
    return objs


def first_json(text: str) -> dict[str, Any] | None:
    for obj in extract_json_objects(text):
        if isinstance(obj, dict):
            return obj
    return None


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {"value": val}
    except (json.JSONDecodeError, TypeError):
        return {"_raw": str(raw)}


def parse_text_tool_calls(content: str, tool_names: set[str]) -> list[ToolCall]:
    """Fallback for small models that print tool calls as JSON (or inside <tool_call> tags) instead of
    using native function calling."""
    calls: list[ToolCall] = []
    for obj in extract_json_objects(content or ""):
        if not isinstance(obj, dict):
            continue
        name = obj.get("name") or obj.get("tool") or obj.get("function")
        if isinstance(name, dict):
            name = name.get("name")
        if name in tool_names:
            args = obj.get("arguments", obj.get("parameters", obj.get("args", {})))
            calls.append(ToolCall(id=f"call_{uuid.uuid4().hex[:8]}", name=name, arguments=_parse_args(args)))
    return calls


class OpenAICompatClient:
    def __init__(self, cfg: LLMConfig):
        from openai import OpenAI

        self.cfg = cfg
        self.model = cfg.model
        self.client = OpenAI(base_url=cfg.base_url, api_key=cfg.api_key, timeout=cfg.timeout_s)

    def chat(self, messages, tools=None, temperature=None, max_tokens=None) -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.cfg.model,
            "messages": messages,
            "temperature": self.cfg.temperature if temperature is None else temperature,
            "max_tokens": max_tokens or self.cfg.max_tokens,
        }
        if self.cfg.seed is not None:
            kwargs["seed"] = self.cfg.seed
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        resp = self.client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message
        content = msg.content or ""
        calls = [
            ToolCall(id=tc.id or f"call_{uuid.uuid4().hex[:8]}", name=tc.function.name,
                     arguments=_parse_args(tc.function.arguments))
            for tc in (msg.tool_calls or [])
        ]
        if not calls and tools:
            names = {t["function"]["name"] for t in tools}
            calls = parse_text_tool_calls(content, names)
            if calls:
                content = re.sub(r"<tool_call>.*?</tool_call>", "", content, flags=re.DOTALL).strip()
        return LLMResponse(content=content, tool_calls=calls, raw=resp)


def make_client(cfg: LLMConfig | None) -> LLMClient | None:
    if cfg is None:
        return None
    if cfg.backend == "mock":
        from redloop.llm.mock import MockLLM

        return MockLLM(cfg)
    return OpenAICompatClient(cfg)
