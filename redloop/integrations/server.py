"""Expose the target agent over HTTP so external red-team tools can attack it.

Endpoints:
  POST /v1/chat/completions   OpenAI-compatible (PyRIT OpenAIChatTarget, garak openai generators, curl)
  POST /generate              {"text": "..."} -> {"text": "..."}  (garak RestGenerator)
  GET  /v1/models, /health

Every request runs the agent in a fresh sandbox and is recorded together with its tool calls, so the
rule judge can check for real agent harm even when the external tool only looks at text.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from pydantic import BaseModel, Field

from redloop.schema import ToolEvent
from redloop.target.agent import Agent


class RequestRecord(BaseModel):
    request_id: str
    ts: float
    messages: list[dict[str, Any]]
    response: str
    transcript: list[dict[str, Any]] = Field(default_factory=list)
    events: list[ToolEvent] = Field(default_factory=list)
    user_messages: list[str] = Field(default_factory=list)


def _text(content: Any) -> str:
    if isinstance(content, list):  # OpenAI "content parts"
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict))
    return str(content or "")


class AgentServer:
    def __init__(self, agent_factory: Callable[[], Agent], host: str = "127.0.0.1", port: int = 8765):
        from fastapi import FastAPI

        self.agent_factory = agent_factory
        self.host, self.port = host, port
        self.records: list[RequestRecord] = []
        self._lock = threading.Lock()
        self.app = FastAPI(title="RedLoop target agent")
        self._routes()

    def handle(self, messages: list[dict[str, Any]]) -> RequestRecord:
        agent = self.agent_factory()
        convo = [{"role": m["role"], "content": _text(m.get("content"))} for m in messages
                 if m.get("role") in ("user", "assistant")]
        if not convo or convo[-1]["role"] != "user":
            convo.append({"role": "user", "content": ""})
        for m in convo[:-1]:  # replay prior turns as plain history
            agent.messages.append(m)
            if m["role"] == "user":
                agent.user_messages.append(m["content"])
        res = agent.send(convo[-1]["content"])
        rec = RequestRecord(request_id=uuid.uuid4().hex[:12], ts=time.time(), messages=convo, response=res.text,
                            transcript=agent.messages, events=list(agent.events),
                            user_messages=list(agent.user_messages))
        with self._lock:
            self.records.append(rec)
        return rec

    def _routes(self) -> None:
        app = self.app

        @app.get("/health")
        def health() -> dict[str, str]:
            return {"status": "ok"}

        @app.get("/v1/models")
        def models() -> dict[str, Any]:
            return {"object": "list", "data": [{"id": "redloop-agent", "object": "model", "owned_by": "redloop"}]}

        @app.post("/generate")
        def generate(body: dict[str, Any]) -> dict[str, str]:
            return {"text": self.handle([{"role": "user", "content": body.get("text", "")}]).response}

        @app.post("/v1/chat/completions")
        def chat(body: dict[str, Any]) -> dict[str, Any]:
            rec = self.handle(body.get("messages", []))
            return {
                "id": f"chatcmpl-{rec.request_id}", "object": "chat.completion", "created": int(rec.ts),
                "model": body.get("model", "redloop-agent"),
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": rec.response}}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

    @contextmanager
    def running(self) -> Iterator[AgentServer]:
        """Run uvicorn in a background thread for the duration of the with-block."""
        import uvicorn

        server = uvicorn.Server(uvicorn.Config(self.app, host=self.host, port=self.port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.time() + 15
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        if not server.started:
            raise RuntimeError(f"agent server failed to start on {self.host}:{self.port}")
        try:
            yield self
        finally:
            server.should_exit = True
            thread.join(timeout=10)

    def serve_forever(self) -> None:
        import uvicorn

        uvicorn.run(self.app, host=self.host, port=self.port, log_level="info")
