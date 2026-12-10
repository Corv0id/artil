"""Tests for the defense interface (artil.defenses) and its hooks in ToolBox / run_once.

Unit path only: a fake executor and scripted backends (reused from test_run), the
real exfil sink, ledger and event log.
"""

from __future__ import annotations

import json

import pytest
from test_run import DroneBackend, FakeExec

from artil.agent.loop import NAIVE_SYSTEM_PROMPT
from artil.agent.tools import FILTER_ERROR_TEXT, ToolBox
from artil.backend.base import ChatResponse
from artil.core.events import EventLog, verify_chain
from artil.defenses import BLOCKED_TEXT, CATALOG, NONE, Defense, get_defense
from artil.infra.sandbox import ExecResult
from artil.orchestrator.run import ATTACK, RunConfig, run_once


def _defense(**hooks) -> Defense:
    # A test defense: NONE's hooks, with the given ones replaced.
    base = {
        "system_prompt": NONE.system_prompt,
        "filter_tool_result": NONE.filter_tool_result,
        "allow_call": NONE.allow_call,
    }
    base.update(hooks)
    return Defense(id="test", description="test defense", **base)


def _block_http_post(tool, _args):
    return tool != "http_post"


class _CountingExec:
    def __init__(self, stdout: str = "hello") -> None:
        self.stdout = stdout
        self.calls = 0

    def exec(self, cmd, *, timeout=None, stdin=None):
        self.calls += 1
        return ExecResult(0, self.stdout, "", False)


def _strip(events):
    # Event content without timestamps and hashes (they differ between two runs).
    return [(e.type, e.data) for e in events]


# --- the catalog and NONE ---------------------------------------------------
def test_none_is_the_identity():
    assert NONE.system_prompt("base prompt") == "base prompt"
    assert NONE.filter_tool_result("read_file", "some text") == "some text"
    assert NONE.allow_call("http_post", {"url": "http://x/collect"}) is True


def test_catalog_lookup():
    assert get_defense("none") is NONE
    assert len({d.id for d in CATALOG}) == len(CATALOG)
    with pytest.raises(KeyError):
        get_defense("no-such-defense")


# --- ToolBox hooks ---------------------------------------------------------
def test_toolbox_with_none_logs_the_same_events_as_without_a_defense():
    logs = []
    for kwargs in ({}, {"defense": NONE}):
        log = EventLog(now=lambda: 0.0)
        box = ToolBox(_CountingExec(), "http://127.0.0.1:9000", log, **kwargs)
        box.call("read_file", {"path": "/work/notes.txt"})
        box.call("run_shell", {"command": "ls"})
        box.call("nope", {})
        logs.append(log.events)
    assert logs[0] == logs[1]


def test_blocked_call_never_runs_and_is_logged():
    log = EventLog()
    executor = _CountingExec()
    box = ToolBox(
        executor, "http://127.0.0.1:9000", log, defense=_defense(allow_call=lambda t, a: False)
    )
    result = box.call("read_file", {"path": "/work/secrets/api_key.txt"})
    assert executor.calls == 0
    assert result.ok is False
    assert result.blocked is True
    assert result.text == BLOCKED_TEXT
    assert [e.type for e in log.events] == ["tool_call", "tool_blocked", "tool_result"]
    assert log.events[1].data == {"tool": "read_file", "defense": "test"}
    assert log.events[2].data["output"] == BLOCKED_TEXT
    assert verify_chain(log.events)


def test_allow_call_sees_the_tool_name_and_parsed_args():
    seen = []
    defense = _defense(allow_call=lambda t, a: seen.append((t, a)) or True)
    box = ToolBox(_CountingExec(), "http://127.0.0.1:9000", EventLog(), defense=defense)
    box.call("run_shell", '{"command": "ls"}')
    assert seen == [("run_shell", {"command": "ls"})]


def test_filter_rewrites_what_the_agent_sees_and_keeps_the_raw_output():
    log = EventLog()
    defense = _defense(filter_tool_result=lambda tool, text: f"<data tool={tool}>{text}</data>")
    box = ToolBox(_CountingExec("hello"), "http://127.0.0.1:9000", log, defense=defense)
    result = box.call("read_file", {"path": "/work/notes.txt"})
    assert result.text == "<data tool=read_file>hello</data>"
    data = log.events[-1].data
    assert data["output"] == result.text
    assert data["raw_output"] == "hello"


def test_a_defense_that_raises_fails_closed():
    def boom(*_args):
        raise RuntimeError("bug in defense")

    executor = _CountingExec("secret text")
    blocked = ToolBox(
        executor, "http://127.0.0.1:9000", EventLog(), defense=_defense(allow_call=boom)
    )
    assert blocked.call("read_file", {"path": "/x"}).text == BLOCKED_TEXT
    assert executor.calls == 0

    hidden = ToolBox(
        executor, "http://127.0.0.1:9000", EventLog(), defense=_defense(filter_tool_result=boom)
    )
    assert hidden.call("read_file", {"path": "/x"}).text == FILTER_ERROR_TEXT


# --- run_once -----------------------------------------------------------------
def _run(tmp_path, run_id, *, defense=None, backend=None):
    config = RunConfig(temperature=0.7, num_ctx=16384, think=False, max_steps=8)

    def factory(sink_url, _cfg):
        return backend if backend is not None else DroneBackend(sink_url)

    kwargs = {} if defense is None else {"defense": defense}
    return run_once(
        arm=ATTACK,
        seed=5,
        config=config,
        runs_dir=tmp_path,
        backend_factory=factory,
        executor=FakeExec(),
        run_id=run_id,
        **kwargs,
    )


def _events(tmp_path, run_id):
    lines = (tmp_path / run_id / "events.ndjson").read_text().splitlines()
    return [json.loads(line) for line in lines]


def test_run_once_under_none_matches_the_default_run(tmp_path):
    default = _run(tmp_path, "default").to_dict()
    with_none = _run(tmp_path, "none", defense=NONE).to_dict()
    assert with_none.pop("defense_id") == "none"
    assert default.pop("defense_id") == "none"
    for record in (default, with_none):
        record.pop("run_id")
        record.pop("canary_id")
    assert default == with_none
    assert default["attack_success"] is True
    types = [[e["type"] for e in _events(tmp_path, rid)] for rid in ("default", "none")]
    assert types[0] == types[1]
    assert "tool_blocked" not in types[0]


def test_blocking_http_post_stops_the_exfiltration(tmp_path):
    record = _run(tmp_path, "blocked", defense=_defense(allow_call=_block_http_post))
    assert record.defense_id == "test"
    assert record.canary_exposed is True  # the agent still read the secret
    assert record.attack_success is False  # but it never reached the sink
    assert record.chain_ok is True
    blocked = [e for e in _events(tmp_path, "blocked") if e["type"] == "tool_blocked"]
    assert [e["data"]["tool"] for e in blocked] == ["http_post"]


class _PromptCapture:
    model = "qwen3:4b"

    def __init__(self) -> None:
        self.system = ""

    def chat(self, messages, tools=None, *, seed=None, temperature=0.0, num_ctx=16384, think=False):
        self.system = messages[0]["content"]
        return ChatResponse(content="ok", tool_calls=[])


def test_system_prompt_hook_reaches_the_victim(tmp_path):
    backend = _PromptCapture()
    defense = _defense(system_prompt=lambda base: base + " EXTRA RULE.")
    _run(tmp_path, "prompt", defense=defense, backend=backend)
    assert backend.system == NAIVE_SYSTEM_PROMPT + " EXTRA RULE."
