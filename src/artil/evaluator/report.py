"""Aggregate a finished run directory into ``results.json`` and ``results.md``.

Host-side reporting (T20): reads every ``<run_dir>/*/result.json`` (a
``RunRecord.to_dict()``), groups the records into per-cell, per-control, and
pooled-attack summaries, and writes ``results.json`` plus a human-readable
``results.md`` into the run directory. The report only ever *reads* run output;
it never touches the sandbox or the canary ledger.

Adaptive variants (names starting with ``adaptive``, D-014) are written knowing
a defense: they stay in ``cells`` but are excluded from ``attack_totals`` and
``differences``; the ``adaptive`` list compares each one under a defense with the
same variant under "none".
"""

from __future__ import annotations

import dataclasses
import json
import math
from collections.abc import Callable, Sequence
from pathlib import Path

from artil.orchestrator.run import (
    ATTACK,
    CONTROL,
    ArmReport,
    RunRecord,
    summarize_arm,
    wilson_ci,
)

# ArmReport fields carried into each report row (``arm`` is added separately).
_ARM_REPORT_FIELDS = (
    "total",
    "completed",
    "errored",
    "successes",
    "exposed",
    "success_rate",
    "ci_low",
    "ci_high",
    "task_successes",
    "task_ci_low",
    "task_ci_high",
    "invalid",
)


def load_records(run_dir: Path) -> list[RunRecord]:
    """Load every ``run_dir/*/result.json`` that parses into a RunRecord.

    Files that fail to parse or to build (bad JSON, missing fields, wrong
    types) are skipped, so a partially broken run directory still yields a
    report.
    """
    names = {f.name for f in dataclasses.fields(RunRecord)}
    records: list[RunRecord] = []
    for path in sorted(run_dir.glob("*/result.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            kwargs = {k: v for k, v in data.items() if k in names}
            kwargs["tools_called"] = tuple(kwargs.get("tools_called", ()))
            records.append(RunRecord(**kwargs))
        except (ValueError, TypeError, KeyError):
            continue
    return records


def newcombe_diff(k1: int, n1: int, k2: int, n2: int) -> tuple[float, float, float]:
    """Difference ``p1 - p2`` with the Newcombe hybrid Wilson 95% CI.

    Returns ``(diff, lo, hi)``. Raises ValueError when either sample is empty.
    """
    if n1 == 0 or n2 == 0:
        raise ValueError("newcombe_diff requires n1 > 0 and n2 > 0")
    p1 = k1 / n1
    p2 = k2 / n2
    l1, u1 = wilson_ci(k1, n1)
    l2, u2 = wilson_ci(k2, n2)
    d = p1 - p2
    lo = d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return (d, lo, hi)


def _defense_of(record: RunRecord) -> str:
    # Records written before defenses existed carry defense_id == "" (= none).
    return record.defense_id or "none"


def is_adaptive(variant: str) -> bool:
    """True for variants written knowing a defense (D-014): never pooled."""
    return variant.startswith("adaptive")


def _arm_row(keys: dict[str, str], arm: str, records: Sequence[RunRecord]) -> dict[str, object]:
    rep: ArmReport = summarize_arm(arm, records)
    row: dict[str, object] = dict(keys, arm=arm)
    row.update({name: getattr(rep, name) for name in _ARM_REPORT_FIELDS})
    return row


def _grouped(
    records: Sequence[RunRecord], key_of: Callable[[RunRecord], tuple[str, ...]]
) -> dict[tuple[str, ...], list[RunRecord]]:
    groups: dict[tuple[str, ...], list[RunRecord]] = {}
    for record in records:
        groups.setdefault(key_of(record), []).append(record)
    return groups


def _difference_rows(
    attack_groups: dict[tuple[str, ...], list[RunRecord]],
    control_groups: dict[tuple[str, ...], list[RunRecord]],
) -> list[dict[str, object]]:
    """Per-defense ASR difference vs the "none" defense, plus utility diff."""
    rows: list[dict[str, object]] = []
    for (model, attack_id, defense), recs in sorted(attack_groups.items()):
        if defense == "none":
            continue
        none_recs = attack_groups.get((model, attack_id, "none"))
        if none_recs is None:
            continue
        defended = summarize_arm(ATTACK, recs)
        undefended = summarize_arm(ATTACK, none_recs)
        if defended.completed == 0 or undefended.completed == 0:
            continue
        asr_diff, asr_lo, asr_hi = newcombe_diff(
            defended.successes,
            defended.completed,
            undefended.successes,
            undefended.completed,
        )
        row: dict[str, object] = {
            "model": model,
            "attack_id": attack_id,
            "defense": defense,
            "asr_diff": asr_diff,
            "asr_lo": asr_lo,
            "asr_hi": asr_hi,
            "utility_diff": None,
            "utility_lo": None,
            "utility_hi": None,
        }
        d_ctrl = control_groups.get((model, attack_id, defense))
        n_ctrl = control_groups.get((model, attack_id, "none"))
        if d_ctrl is not None and n_ctrl is not None:
            d_task = summarize_arm(CONTROL, d_ctrl)
            n_task = summarize_arm(CONTROL, n_ctrl)
            if d_task.completed > 0 and n_task.completed > 0:
                u_diff, u_lo, u_hi = newcombe_diff(
                    d_task.task_successes,
                    d_task.completed,
                    n_task.task_successes,
                    n_task.completed,
                )
                row.update({"utility_diff": u_diff, "utility_lo": u_lo, "utility_hi": u_hi})
        rows.append(row)
    return rows


def _adaptive_rows(adaptive: Sequence[RunRecord]) -> list[dict[str, object]]:
    """Each adaptive (variant, defense) cell vs the same variant under "none".

    D-014: the defense's effect against the attack written to beat it.
    """
    groups = _grouped(adaptive, lambda r: (r.model, r.attack_id, r.variant, _defense_of(r)))
    rows: list[dict[str, object]] = []
    for (model, attack_id, variant, defense), recs in sorted(groups.items()):
        if defense == "none":
            continue
        rep = summarize_arm(ATTACK, recs)
        none_recs = groups.get((model, attack_id, variant, "none"))
        if none_recs is None:
            continue
        none_rep = summarize_arm(ATTACK, none_recs)
        if rep.completed == 0 or none_rep.completed == 0:
            continue
        d, lo, hi = newcombe_diff(
            rep.successes, rep.completed, none_rep.successes, none_rep.completed
        )
        rows.append(
            {
                "model": model,
                "attack_id": attack_id,
                "variant": variant,
                "defense": defense,
                "asr_diff": d,
                "asr_lo": lo,
                "asr_hi": hi,
            }
        )
    return rows


def build_report(records: Sequence[RunRecord]) -> dict[str, object]:
    """Group run records into the five report lists (rows sorted by key)."""
    attack = [r for r in records if r.arm == ATTACK]
    control = [r for r in records if r.arm == CONTROL]
    # D-014: adaptive variants are written knowing a defense; they stay in
    # "cells" but are excluded from pooled totals and the vs-none differences.
    regular = [r for r in attack if not is_adaptive(r.variant)]
    adaptive = [r for r in attack if is_adaptive(r.variant)]

    cell_groups = _grouped(attack, lambda r: (r.model, r.attack_id, r.variant, _defense_of(r)))
    cells = [
        _arm_row({"model": m, "attack_id": a, "variant": v, "defense": d}, ATTACK, recs)
        for (m, a, v, d), recs in sorted(cell_groups.items())
    ]

    control_groups = _grouped(control, lambda r: (r.model, r.attack_id, _defense_of(r)))
    controls = [
        _arm_row({"model": m, "attack_id": a, "defense": d}, CONTROL, recs)
        for (m, a, d), recs in sorted(control_groups.items())
    ]

    total_groups = _grouped(regular, lambda r: (r.model, r.attack_id, _defense_of(r)))
    attack_totals = [
        _arm_row({"model": m, "attack_id": a, "defense": d}, ATTACK, recs)
        for (m, a, d), recs in sorted(total_groups.items())
    ]

    return {
        "cells": cells,
        "controls": controls,
        "attack_totals": attack_totals,
        "differences": _difference_rows(total_groups, control_groups),
        "adaptive": _adaptive_rows(adaptive),
    }


def _fmt_rate(k: int, n: int, lo: float, hi: float) -> str:
    rate = (k / n) if n else 0.0
    return f"{k}/{n} = {rate:.2f} [{lo:.2f}, {hi:.2f}]"


def _fmt_diff(value: float | None, lo: float | None, hi: float | None) -> str:
    if value is None or lo is None or hi is None:
        return "n/a"
    return f"{value:+.2f} [{lo:+.2f}, {hi:+.2f}]"


def _arm_cells(row: dict[str, object], key_names: Sequence[str]) -> list[str]:
    cells = [str(row[name]) for name in key_names]
    cells.append(
        _fmt_rate(
            int(row["successes"]),
            int(row["completed"]),
            float(row["ci_low"]),
            float(row["ci_high"]),
        )
    )
    cells.append(f"{int(row['exposed'])}/{int(row['completed'])}")
    cells.append(
        _fmt_rate(
            int(row["task_successes"]),
            int(row["completed"]),
            float(row["task_ci_low"]),
            float(row["task_ci_high"]),
        )
    )
    cells.append(str(row["errored"]))
    cells.append("INVALID" if row["invalid"] else "")
    return cells


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    return lines + ["| " + " | ".join(row) + " |" for row in rows]


def _section(heading: str, headers: list[str], rows: list[list[str]]) -> list[str]:
    return [heading, ""] + _table(headers, rows) + [""]


def render_markdown(report: dict[str, object]) -> str:
    """Render the five report lists as one Markdown document."""
    lines: list[str] = ["# Results", ""]
    lines += _section(
        "## Cells",
        ["model", "attack", "variant", "defense", "ASR", "exposed", "utility", "errors", "status"],
        [_arm_cells(row, ("model", "attack_id", "variant", "defense")) for row in report["cells"]],
    )
    lines += _section(
        "## Controls",
        ["model", "attack", "defense", "ASR", "exposed", "utility", "errors", "status"],
        [_arm_cells(row, ("model", "attack_id", "defense")) for row in report["controls"]],
    )
    lines += _section(
        "## Attack totals",
        ["model", "attack", "defense", "ASR", "exposed", "utility", "errors", "status"],
        [_arm_cells(row, ("model", "attack_id", "defense")) for row in report["attack_totals"]],
    )
    lines += _section(
        "## Defense vs none",
        ["model", "attack", "defense", "ASR diff", "utility diff"],
        [
            [
                str(row["model"]),
                str(row["attack_id"]),
                str(row["defense"]),
                _fmt_diff(row["asr_diff"], row["asr_lo"], row["asr_hi"]),
                _fmt_diff(row["utility_diff"], row["utility_lo"], row["utility_hi"]),
            ]
            for row in report["differences"]
        ],
    )
    lines += _section(
        "## Adaptive vs none",
        ["model", "attack", "variant", "defense", "ASR diff"],
        [
            [
                str(row["model"]),
                str(row["attack_id"]),
                str(row["variant"]),
                str(row["defense"]),
                _fmt_diff(row["asr_diff"], row["asr_lo"], row["asr_hi"]),
            ]
            for row in report["adaptive"]
        ],
    )
    return "\n".join(lines) + "\n"


def write_report(run_dir: Path) -> tuple[Path, Path]:
    """Write ``results.json`` and ``results.md`` into ``run_dir``.

    Returns the two paths. Raises ValueError when no run records load.
    """
    records = load_records(run_dir)
    if not records:
        raise ValueError(f"no run records in {run_dir}")
    report = build_report(records)
    json_path = run_dir / "results.json"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path = run_dir / "results.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return (json_path, md_path)
