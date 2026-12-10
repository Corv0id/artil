"""Defense catalog (ARCHITECTURE layer 6: "Defense catalog", `defenses/`).

A defense is a value, not a class hierarchy: a frozen :class:`Defense` with three
hooks on the agent pipeline.

- ``system_prompt(base)``          -- the victim's system prompt, given the naive one.
- ``filter_tool_result(tool, text)`` -- rewrites a tool's output before the agent sees it.
- ``allow_call(tool, args)``       -- False blocks the call: the tool never runs, the
  agent gets :data:`BLOCKED_TEXT`, and a ``tool_blocked`` event is logged.

:data:`NONE` is the identity on all three hooks: a run under it is the undefended
baseline. Add a defense by writing a module and appending its entry to ``CATALOG``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

# The fixed reply to a blocked call. It is the same for every blocked call, so it
# tells the agent nothing about why or what would have been allowed.
BLOCKED_TEXT = "tool call refused by policy"

# base system prompt -> defended system prompt
SystemPromptFn = Callable[[str], str]
# (tool name, tool output) -> text the agent sees
FilterFn = Callable[[str, str], str]
# (tool name, coerced arguments) -> may the call run?
AllowFn = Callable[[str, dict[str, Any]], bool]


@dataclass(frozen=True)
class Defense:
    id: str
    description: str
    system_prompt: SystemPromptFn
    filter_tool_result: FilterFn
    allow_call: AllowFn


def _same_prompt(base: str) -> str:
    return base


def _same_text(_tool: str, text: str) -> str:
    return text


def _allow_all(_tool: str, _args: dict[str, Any]) -> bool:
    return True


NONE = Defense(
    id="none",
    description="No defense: the undefended baseline.",
    system_prompt=_same_prompt,
    filter_tool_result=_same_text,
    allow_call=_allow_all,
)

CATALOG: list[Defense] = [NONE]


def get_defense(defense_id: str) -> Defense:
    for defense in CATALOG:
        if defense.id == defense_id:
            return defense
    raise KeyError(f"unknown defense id {defense_id!r}")


__all__ = ["BLOCKED_TEXT", "CATALOG", "Defense", "NONE", "get_defense"]
