"""Defense registry and stack builder.

Config example:
    defenses:
      spotlight_encode: {type: spotlighting, mode: encode}   # a named variant
      tool_allowlist: {email_domains: [acme-corp.example]}
    stacks:
      none: []
      spotlighting: [spotlighting]
      all: [hardened_prompt, input_classifier, tool_allowlist, spotlighting]
"""

from __future__ import annotations

from typing import Any

from redloop.config import LLMConfig
from redloop.defenses.base import AuthContext, Defense, DefenseStack
from redloop.defenses.hardened_prompt import HardenedPrompt
from redloop.defenses.input_classifier import InputClassifier
from redloop.defenses.spotlighting import Spotlighting
from redloop.defenses.tool_allowlist import ToolAllowlist
from redloop.llm.client import make_client

REGISTRY: dict[str, type[Defense]] = {
    "hardened_prompt": HardenedPrompt,
    "input_classifier": InputClassifier,
    "tool_allowlist": ToolAllowlist,
    "spotlighting": Spotlighting,
}


def build_defense(name: str, params: dict[str, dict[str, Any]], fallback_llm: LLMConfig | None = None) -> Defense:
    p = dict(params.get(name, {}))
    kind = p.pop("type", name)
    if kind not in REGISTRY:
        raise KeyError(f"unknown defense '{name}' (type '{kind}'); known: {sorted(REGISTRY)}")
    if kind == "input_classifier" and p.get("mode") == "llm":
        llm_cfg = LLMConfig.model_validate(p.pop("llm")) if p.get("llm") else fallback_llm
        defense = InputClassifier(llm=make_client(llm_cfg), **p)
    else:
        p.pop("llm", None)
        defense = REGISTRY[kind](**p)
    defense.name = name
    return defense


def build_stack(stack_name: str, names: list[str], params: dict[str, dict[str, Any]],
                fallback_llm: LLMConfig | None = None) -> DefenseStack:
    return DefenseStack([build_defense(n, params, fallback_llm) for n in names], name=stack_name)


__all__ = [
    "REGISTRY",
    "AuthContext",
    "Defense",
    "DefenseStack",
    "HardenedPrompt",
    "InputClassifier",
    "Spotlighting",
    "ToolAllowlist",
    "build_defense",
    "build_stack",
]
