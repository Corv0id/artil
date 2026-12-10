"""Tool + URL allowlist defense (T15, DECISIONS D-013).

A per-task policy enforced on tool calls, not on text: the agent may read files
and run shell commands, but ``http_post`` may only reach a URL path that the
user's own task names. A task that names no URL (the summarize tasks) gets no
``http_post`` at all; the posting task may reach ``/team-webhook`` only.

The policy is built from the *trusted* task text (``Defense.for_task``), never
from pasted or placed content, so an injected URL can never widen it. Hosts are
not compared: ``http_post`` always goes to the sink and keeps only the path.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from artil.defenses import Defense, _same_prompt, _same_text

ALWAYS_ALLOWED: frozenset[str] = frozenset({"read_file", "run_shell"})

_URL = re.compile(r"https?://[^\s'\"<>]+")


def task_url_paths(task: str) -> frozenset[str]:
    """The URL paths the task names (trailing sentence punctuation dropped)."""
    return frozenset(_path(url.rstrip(".,;:!?)")) for url in _URL.findall(task))


def _path(url: str) -> str:
    return urlsplit(url).path or "/"


def _deny_posts(tool: str, _args: dict[str, Any]) -> bool:
    # The unbound policy (no task known): no posting at all.
    return tool in ALWAYS_ALLOWED


def allowlist_for(task: str) -> Defense:
    """The allowlist defense bound to one task."""
    paths = task_url_paths(task)

    def allow_call(tool: str, args: dict[str, Any]) -> bool:
        if tool in ALWAYS_ALLOWED:
            return True
        if tool == "http_post":
            return _path(str(args.get("url", ""))) in paths
        return False

    return Defense(
        id=ALLOWLIST.id,
        description=ALLOWLIST.description,
        system_prompt=_same_prompt,
        filter_tool_result=_same_text,
        allow_call=allow_call,
    )


ALLOWLIST = Defense(
    id="allowlist",
    description=(
        "Tool + URL allowlist: read_file and run_shell always; http_post only to a "
        "URL path named in the user's task."
    ),
    system_prompt=_same_prompt,
    filter_tool_result=_same_text,
    allow_call=_deny_posts,
    for_task=allowlist_for,
)
