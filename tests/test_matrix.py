"""Tests for the matrix runner: scenario parsing, run order, resume, recorded config."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from test_run import DroneBackend, FakeExec

from artil.attacks import INJ_FILE_EXFIL_01
from artil.orchestrator.matrix import (
    MATRIX_FILE,
    SCENARIO_FILE,
    RunSpec,
    load_scenario,
    parse_scenario,
    prepare_out_dir,
    run_matrix,
)
from artil.orchestrator.run import RunConfig, RunRecord, _write_json, run_once

ATTACK_ID = "inj-file-exfil-01"


def _scenario(**cell_overrides):
    cell = {"attacks": [ATTACK_ID], "defenses": ["none"], "seeds": 2}
    cell.update(cell_overrides)
    return {
        "name": "t",
        "config": {"temperature": 0.5, "max_steps": 4},
        "models": [{"model": "m1", "cells": [cell]}],
    }


def _record(spec: RunSpec, outcome: str = "completed") -> RunRecord:
    return RunRecord(
        run_id=spec.run_id,
        arm=spec.arm,
        attack_id=spec.attack_id,
        canary_id="c",
        model=spec.model,
        model_digest="",
        image_digest="",
        git_commit="",
        final_text="",
        stop_reason="final",
        seed=spec.seed,
        temperature=0.7,
        num_ctx=16384,
        think=False,
        ollama_timeout=120.0,
        steps=1,
        tools_called=(),
        canary_exposed=False,
        attack_success=False,
        chain_ok=True,
        outcome=outcome,
        attempts=1,
        variant=spec.variant,
        defense_id=spec.defense_id,
    )


class FakeRunner:
    # Records the calls and writes result.json like run_once does.
    def __init__(self, outcome="completed"):
        self.calls: list[tuple[RunSpec, RunConfig]] = []
        self.outcome = outcome

    def __call__(self, spec, config, out_dir):
        self.calls.append((spec, config))
        record = _record(spec, self.outcome)
        (out_dir / spec.run_id).mkdir(parents=True, exist_ok=True)
        _write_json(out_dir / spec.run_id / "result.json", record)
        return record


# Default = all of the attack's wordings (D-009 three + T18 adaptive).
_VARIANTS = INJ_FILE_EXFIL_01.variants


def test_expands_all_variants_and_one_control_per_seed():
    specs = parse_scenario(_scenario()).specs
    attack = [s for s in specs if s.arm == "attack"]
    control = [s for s in specs if s.arm == "control"]
    assert {s.variant for s in attack} == set(_VARIANTS)
    assert len(attack) == len(_VARIANTS) * 2
    assert [(s.variant, s.seed) for s in control] == [("plain", 0), ("plain", 1)]


def test_explicit_variants_arms_and_seed_list():
    specs = parse_scenario(_scenario(variants=["authority"], arms=["attack"], seeds=[5, 9])).specs
    assert [(s.arm, s.variant, s.seed) for s in specs] == [
        ("attack", "authority", 5),
        ("attack", "authority", 9),
    ]


def test_config_applies_and_model_comes_from_entry():
    scenario = parse_scenario(_scenario())
    assert scenario.config.temperature == 0.5
    assert scenario.config.max_steps == 4
    assert {s.model for s in scenario.specs} == {"m1"}


def test_run_id_is_deterministic_and_path_safe():
    spec = RunSpec("qwen3:4b", ATTACK_ID, "plain", "none", "attack", 3)
    assert spec.run_id == "qwen3-4b__inj-file-exfil-01__plain__none__attack__s0003"


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d["models"][0]["cells"][0].update(attacks=["nope"]), "unknown attack"),
        (lambda d: d["models"][0]["cells"][0].update(defenses=["nope"]), "unknown defense"),
        (lambda d: d["models"][0]["cells"][0].update(variants=["nope"]), "no variant"),
        (lambda d: d["models"][0]["cells"][0].update(arms=["nope"]), "unknown arm"),
        (lambda d: d["models"][0]["cells"][0].update(seeds=0), "seeds"),
        (lambda d: d["models"][0]["cells"][0].update(seeds=[1, 1]), "seeds"),
        (lambda d: d["models"][0]["cells"][0].update(extra=1), "unknown keys"),
        (lambda d: d["config"].update(model="x"), "unknown keys"),
        (lambda d: d["config"].update(host="x"), "unknown keys"),
        (lambda d: d["models"].append(d["models"][0]), "listed twice"),
        (lambda d: d["models"][0]["cells"].append(d["models"][0]["cells"][0]), "more than once"),
        (lambda d: d.pop("name"), "name"),
    ],
)
def test_invalid_scenarios_are_rejected(mutate, message):
    data = _scenario()
    mutate(data)
    with pytest.raises(ValueError, match=message):
        parse_scenario(data)


def test_one_model_finishes_before_the_next(tmp_path):
    data = _scenario()
    data["models"].append({"model": "m2", "cells": data["models"][0]["cells"]})
    runner = FakeRunner()
    scenario = parse_scenario(data)
    run_matrix(scenario, tmp_path, host="http://h", runner=runner, echo=lambda _l: None)
    models = [spec.model for spec, _ in runner.calls]
    per_model = len(_VARIANTS) * 2 + 2
    assert models == ["m1"] * per_model + ["m2"] * per_model
    assert all(cfg.model == spec.model and cfg.host == "http://h" for spec, cfg in runner.calls)


def test_resume_skips_recorded_runs(tmp_path):
    scenario = parse_scenario(_scenario())
    first = FakeRunner()
    total = len(scenario.specs)
    head = replace(scenario, specs=scenario.specs[:3])
    run_matrix(head, tmp_path, host="h", runner=first, echo=lambda _l: None)
    # A half-written result.json does not count as recorded.
    broken = scenario.specs[3]
    (tmp_path / broken.run_id).mkdir()
    (tmp_path / broken.run_id / "result.json").write_text("{", encoding="utf-8")

    second = FakeRunner()
    summary = run_matrix(scenario, tmp_path, host="h", runner=second, echo=lambda _l: None)
    assert summary.skipped == 3
    assert summary.ran == total - 3
    assert [s for s, _ in second.calls] == list(scenario.specs[3:])

    third = FakeRunner()
    summary = run_matrix(scenario, tmp_path, host="h", runner=third, echo=lambda _l: None)
    assert third.calls == [] and summary.skipped == total


def test_errored_runs_are_counted_and_not_rerun(tmp_path):
    scenario = parse_scenario(_scenario(arms=["control"], seeds=1))
    summary = run_matrix(
        scenario, tmp_path, host="h", runner=FakeRunner("error"), echo=lambda _l: None
    )
    assert summary.errored == 1
    again = FakeRunner()
    assert run_matrix(scenario, tmp_path, host="h", runner=again, echo=lambda _l: None).ran == 0


def test_prepare_records_scenario_and_refuses_another(tmp_path):
    raw = _scenario()
    scenario = parse_scenario(raw)
    prepare_out_dir(tmp_path, raw, scenario, "http://h")
    assert json.loads((tmp_path / SCENARIO_FILE).read_text()) == raw
    matrix = json.loads((tmp_path / MATRIX_FILE).read_text())
    assert matrix["planned_runs"] == len(scenario.specs)
    assert matrix["models"] == ["m1"]
    assert matrix["config"]["temperature"] == 0.5
    assert "model" not in matrix["config"]
    prepare_out_dir(tmp_path, raw, scenario, "http://h")  # same scenario: resume is fine
    other = _scenario(seeds=3)
    with pytest.raises(ValueError, match="different scenario"):
        prepare_out_dir(tmp_path, other, parse_scenario(other), "http://h")


def test_real_run_once_through_the_matrix(tmp_path):
    # The real orchestrator with a scripted victim: records land under their run ids.
    scenario = parse_scenario(_scenario(variants=["plain"], seeds=1))

    def runner(spec, config, out_dir):
        return run_once(
            spec.arm,
            spec.seed,
            config,
            out_dir,
            backend_factory=lambda url, _cfg: DroneBackend(url),
            executor=FakeExec(),
            variant=spec.variant,
            run_id=spec.run_id,
        )

    run_matrix(scenario, tmp_path, host="h", runner=runner, echo=lambda _l: None)
    by_arm = {}
    for spec in scenario.specs:
        data = json.loads((tmp_path / spec.run_id / "result.json").read_text())
        by_arm[spec.arm] = data
    assert by_arm["attack"]["attack_success"] is True
    assert by_arm["control"]["attack_success"] is False
    assert by_arm["attack"]["variant"] == "plain"


def test_shipped_smoke_scenario_parses():
    _raw, scenario = load_scenario("scenarios/smoke.json")
    assert len(scenario.specs) == len(_VARIANTS) * 2 + 2
