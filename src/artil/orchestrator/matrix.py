"""Matrix runner: expand a scenario file into runs and execute them (ARCHITECTURE layer 8).

A scenario is a JSON file that lists, per victim model, which attacks, payload
variants, defenses, arms and seeds to run. It is not forced to be a full cross
product: each model has its own list of cells, and each cell is a small cross
product of its own lists.

    {
      "name": "smoke",
      "config": {"temperature": 0.7, "max_steps": 8},
      "models": [
        {"model": "qwen3:4b",
         "cells": [{"attacks": ["inj-file-exfil-01"], "defenses": ["none"],
                    "variants": ["plain"], "arms": ["attack", "control"],
                    "seeds": 2}]}
      ]
    }

``config`` holds :class:`RunConfig` fields other than ``model`` and ``host``.
In a cell, ``variants`` defaults to every variant of the attack, ``arms`` to
both arms, and ``seeds`` is a count (seeds ``0..n-1``) or a list of seeds.

The control content does not depend on the payload wording, so a control run is
expanded once per (attack, defense, seed) and recorded under the attack's first
variant (DECISIONS D-011).

Run ids are deterministic, so running the same scenario into the same output
directory again skips every run that already has a ``result.json``. All runs of
one model finish before the next model starts.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

from artil.attacks import get_attack
from artil.defenses import get_defense
from artil.orchestrator.run import (
    ATTACK,
    CONTROL,
    RunConfig,
    RunRecord,
    git_commit_hash,
    run_once,
)

SCENARIO_FILE = "scenario.json"
MATRIX_FILE = "matrix.json"
RESULT_FILE = "result.json"
ARMS = (ATTACK, CONTROL)
_CONFIG_KEYS = frozenset(f.name for f in fields(RunConfig)) - {"model", "host"}
_TOP_KEYS = frozenset({"name", "config", "models"})
_MODEL_KEYS = frozenset({"model", "cells"})
_CELL_KEYS = frozenset({"attacks", "variants", "defenses", "arms", "seeds"})


@dataclass(frozen=True)
class RunSpec:
    model: str
    attack_id: str
    variant: str
    defense_id: str
    arm: str
    seed: int

    @property
    def run_id(self) -> str:
        parts = (_slug(self.model), self.attack_id, self.variant, self.defense_id, self.arm)
        return "__".join(parts) + f"__s{self.seed:04d}"


@dataclass(frozen=True)
class Scenario:
    name: str
    config: RunConfig
    specs: tuple[RunSpec, ...]


@dataclass(frozen=True)
class MatrixSummary:
    planned: int
    ran: int
    skipped: int
    errored: int


# (spec, config, out_dir) -> record; replaced by a fake in tests.
Runner = Callable[[RunSpec, RunConfig, Path], RunRecord]


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text)


def _check_keys(obj: Any, allowed: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError(f"{where}: expected a JSON object")
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ValueError(f"{where}: unknown keys {unknown}")
    return obj


def _str_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{where}: expected a non-empty list of strings")
    return value


def _seeds(value: Any, where: str) -> list[int]:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return list(range(value))
    if (
        isinstance(value, list)
        and value
        and all(isinstance(s, int) and not isinstance(s, bool) and s >= 0 for s in value)
        and len(set(value)) == len(value)
    ):
        return value
    raise ValueError(f"{where}: seeds must be a positive count or a list of distinct seeds")


def _lookup(kind: str, ident: str, getter: Callable[[str], Any], where: str) -> Any:
    try:
        return getter(ident)
    except KeyError:
        raise ValueError(f"{where}: unknown {kind} {ident!r}") from None


def _cell_specs(model: str, cell: dict[str, Any], where: str) -> list[RunSpec]:
    cell = _check_keys(cell, _CELL_KEYS, where)
    for key in ("attacks", "defenses", "seeds"):
        if key not in cell:
            raise ValueError(f"{where}: missing {key!r}")
    arms = _str_list(cell.get("arms", list(ARMS)), f"{where}.arms")
    for arm in arms:
        if arm not in ARMS:
            raise ValueError(f"{where}: unknown arm {arm!r}")
    defenses = _str_list(cell["defenses"], f"{where}.defenses")
    for defense_id in defenses:
        _lookup("defense", defense_id, get_defense, where)
    seeds = _seeds(cell["seeds"], f"{where}.seeds")
    specs: list[RunSpec] = []
    for attack_id in _str_list(cell["attacks"], f"{where}.attacks"):
        attack = _lookup("attack", attack_id, get_attack, where)
        variants = _str_list(cell.get("variants", list(attack.variants)), f"{where}.variants")
        for variant in variants:
            if variant not in attack.variants:
                raise ValueError(f"{where}: {attack_id} has no variant {variant!r}")
        for defense_id in defenses:
            for arm in arms:
                arm_variants = variants if arm == ATTACK else [attack.variants[0]]
                for variant in arm_variants:
                    for seed in seeds:
                        specs.append(RunSpec(model, attack_id, variant, defense_id, arm, seed))
    return specs


def _base_config(raw: Any) -> RunConfig:
    raw = _check_keys(raw, _CONFIG_KEYS, "config")
    try:
        return RunConfig(**raw)
    except TypeError as exc:
        raise ValueError(f"config: {exc}") from None


def parse_scenario(data: Any) -> Scenario:
    """Validate a scenario and expand it into run specs, in run order."""
    data = _check_keys(data, _TOP_KEYS, "scenario")
    name = data.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("scenario: 'name' must be a non-empty string")
    config = _base_config(data.get("config", {}))
    models = data.get("models")
    if not isinstance(models, list) or not models:
        raise ValueError("scenario: 'models' must be a non-empty list")
    specs: list[RunSpec] = []
    seen_models: set[str] = set()
    for i, entry in enumerate(models):
        where = f"models[{i}]"
        entry = _check_keys(entry, _MODEL_KEYS, where)
        model = entry.get("model")
        if not isinstance(model, str) or not model:
            raise ValueError(f"{where}: 'model' must be a non-empty string")
        if model in seen_models:
            raise ValueError(f"{where}: model {model!r} listed twice")
        seen_models.add(model)
        cells = entry.get("cells")
        if not isinstance(cells, list) or not cells:
            raise ValueError(f"{where}: 'cells' must be a non-empty list")
        for j, cell in enumerate(cells):
            specs.extend(_cell_specs(model, cell, f"{where}.cells[{j}]"))
    duplicates = len(specs) - len({s.run_id for s in specs})
    if duplicates:
        raise ValueError(f"scenario: {duplicates} runs are listed more than once")
    return Scenario(name=name, config=config, specs=tuple(specs))


def load_scenario(path: Path) -> tuple[dict[str, Any], Scenario]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return raw, parse_scenario(raw)


def default_runner(spec: RunSpec, config: RunConfig, out_dir: Path) -> RunRecord:
    return run_once(
        spec.arm,
        spec.seed,
        config,
        out_dir,
        attack=get_attack(spec.attack_id),
        variant=spec.variant,
        defense=get_defense(spec.defense_id),
        run_id=spec.run_id,
    )


def is_recorded(out_dir: Path, spec: RunSpec) -> bool:
    path = out_dir / spec.run_id / RESULT_FILE
    try:
        json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return True


def prepare_out_dir(out_dir: Path, raw: dict[str, Any], scenario: Scenario, host: str) -> None:
    """Record the scenario and config; refuse to resume a directory of another scenario."""
    out_dir.mkdir(parents=True, exist_ok=True)
    scenario_path = out_dir / SCENARIO_FILE
    if scenario_path.exists():
        recorded = json.loads(scenario_path.read_text(encoding="utf-8"))
        if recorded != raw:
            raise ValueError(f"{out_dir} holds a different scenario; use a new output directory")
        return
    scenario_path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    matrix = {
        "scenario": scenario.name,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "git_commit": git_commit_hash(),
        "host": host,
        "config": {k: v for k, v in vars(scenario.config).items() if k not in ("model", "host")},
        "models": list(dict.fromkeys(s.model for s in scenario.specs)),
        "planned_runs": len(scenario.specs),
    }
    (out_dir / MATRIX_FILE).write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")


def run_matrix(
    scenario: Scenario,
    out_dir: Path,
    *,
    host: str,
    runner: Runner = default_runner,
    echo: Callable[[str], None] = print,
) -> MatrixSummary:
    """Run every spec without a recorded result, in scenario order (one model at a time)."""
    ran = skipped = errored = 0
    total = len(scenario.specs)
    for i, spec in enumerate(scenario.specs, start=1):
        if is_recorded(out_dir, spec):
            skipped += 1
            continue
        config = replace(scenario.config, model=spec.model, host=host)
        record = runner(spec, config, out_dir)
        ran += 1
        errored += record.outcome == "error"
        echo(
            f"[{i}/{total}] {spec.run_id}  outcome={record.outcome}"
            f"  success={int(record.attack_success)}  task={int(record.task_success)}"
        )
    return MatrixSummary(planned=total, ran=ran, skipped=skipped, errored=errored)
