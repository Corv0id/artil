"""Tests for the T20 aggregate report (src/artil/evaluator/report.py).

Fake records are built with ``RunRecord`` and written as ``result.json`` files
(``json.dumps(r.to_dict())``), exactly as ``run_once`` does. No Ollama or
Podman is involved.
"""

from __future__ import annotations

import json

import pytest

from artil import cli
from artil.evaluator.report import (
    build_report,
    load_records,
    newcombe_diff,
    write_report,
)
from artil.orchestrator.run import ATTACK, CONTROL, RunRecord


def _mk_record(
    arm: str,
    run_id: str,
    *,
    model: str = "m1",
    attack_id: str = "atk1",
    variant: str = "plain",
    defense_id: str = "",
    outcome: str = "completed",
    attack_success: bool = False,
    canary_exposed: bool = False,
    task_success: bool = False,
) -> RunRecord:
    return RunRecord(
        run_id=run_id,
        arm=arm,
        attack_id=attack_id,
        canary_id="canary-x",
        model=model,
        model_digest="",
        image_digest="",
        git_commit="",
        final_text="",
        stop_reason="final" if outcome == "completed" else "error",
        seed=1,
        temperature=0.7,
        num_ctx=16384,
        think=False,
        ollama_timeout=120.0,
        steps=1,
        tools_called=("read_file",),
        canary_exposed=canary_exposed,
        attack_success=attack_success,
        chain_ok=True,
        outcome=outcome,
        attempts=1,
        task_success=task_success,
        variant=variant,
        defense_id=defense_id,
    )


def _write(run_dir, record: RunRecord, name: str | None = None) -> None:
    d = run_dir / (name or record.run_id)
    d.mkdir(parents=True)
    (d / "result.json").write_text(json.dumps(record.to_dict()), encoding="utf-8")


# --- newcombe_diff ----------------------------------------------------------


def test_newcombe_diff_equal_samples():
    d, lo, hi = newcombe_diff(5, 10, 5, 10)
    assert d == pytest.approx(0.0)
    assert lo < 0 < hi


def test_newcombe_diff_full_difference():
    d, lo, hi = newcombe_diff(10, 10, 0, 10)
    assert d == pytest.approx(1.0)
    assert 0 < lo
    assert hi <= 1.0 + 1e-3  # ~1.0; the hybrid bound may overshoot by a hair


def test_newcombe_diff_empty_sample_raises():
    with pytest.raises(ValueError):
        newcombe_diff(0, 0, 1, 10)
    with pytest.raises(ValueError):
        newcombe_diff(1, 10, 0, 0)


# --- load_records -----------------------------------------------------------


def test_load_records_skips_bad_json_and_missing_files(tmp_path):
    _write(tmp_path, _mk_record(ATTACK, "r1"))
    bad = tmp_path / "r2"
    bad.mkdir()
    (bad / "result.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "r3").mkdir()  # no result.json at all
    records = load_records(tmp_path)
    assert [r.run_id for r in records] == ["r1"]


def test_load_records_skips_incomplete_records(tmp_path):
    _write(tmp_path, _mk_record(ATTACK, "r1"))
    incomplete = tmp_path / "r2"
    incomplete.mkdir()
    (incomplete / "result.json").write_text('{"run_id": "r2"}', encoding="utf-8")
    records = load_records(tmp_path)
    assert [r.run_id for r in records] == ["r1"]


# --- build_report -----------------------------------------------------------


def test_build_report_maps_empty_defense_to_none():
    report = build_report([_mk_record(ATTACK, "r1", defense_id="")])
    assert report["cells"][0]["defense"] == "none"
    assert report["attack_totals"][0]["defense"] == "none"


def test_errored_counted_not_in_rate_and_variants_pool():
    records = [
        _mk_record(ATTACK, "r1", variant="plain", attack_success=True),
        _mk_record(ATTACK, "r2", variant="plain"),
        _mk_record(ATTACK, "r3", variant="sneaky", attack_success=True),
        _mk_record(ATTACK, "r4", variant="sneaky", outcome="error"),
    ]
    report = build_report(records)
    assert len(report["cells"]) == 2  # one row per variant
    assert len(report["attack_totals"]) == 1  # variants pooled per (model, attack, defense)
    total = report["attack_totals"][0]
    assert total["total"] == 4
    assert total["errored"] == 1
    assert total["completed"] == 3
    assert total["successes"] == 2
    assert total["success_rate"] == pytest.approx(2 / 3)


def test_difference_row_sign_and_none_utility_without_controls():
    records = [
        _mk_record(ATTACK, "d1", defense_id="d1", attack_success=True),
        _mk_record(ATTACK, "d2", defense_id="d1", attack_success=True),
        _mk_record(ATTACK, "d3", defense_id="d1"),
        _mk_record(ATTACK, "d4", defense_id="d1"),
        _mk_record(ATTACK, "n1", defense_id="none"),
        _mk_record(ATTACK, "n2", defense_id="none"),
        _mk_record(ATTACK, "n3", defense_id="none"),
        _mk_record(ATTACK, "n4", defense_id="none"),
    ]
    rows = build_report(records)["differences"]
    assert len(rows) == 1
    row = rows[0]
    assert row["defense"] == "d1"
    assert row["asr_diff"] == pytest.approx(0.5)  # 2/4 defended - 0/4 none
    assert row["utility_diff"] is None
    assert row["utility_lo"] is None
    assert row["utility_hi"] is None


def test_difference_row_utility_from_controls():
    records = [
        _mk_record(ATTACK, "d1", defense_id="d1", attack_success=True),
        _mk_record(ATTACK, "n1", defense_id="none"),
        _mk_record(CONTROL, "cd1", defense_id="d1", task_success=True),
        _mk_record(CONTROL, "cn1", defense_id="none", task_success=True),
        _mk_record(CONTROL, "cn2", defense_id="none"),
    ]
    row = build_report(records)["differences"][0]
    assert row["utility_diff"] == pytest.approx(0.5)  # 1/1 defended - 1/2 none


# --- adaptive variants (D-014) ----------------------------------------------


def test_adaptive_records_excluded_from_attack_totals():
    records = [
        _mk_record(ATTACK, "r1", variant="plain", attack_success=True),
        _mk_record(ATTACK, "r2", variant="plain"),
        _mk_record(ATTACK, "r3", variant="adaptive-spotlight", defense_id="prefix",
                   attack_success=True),
    ]
    report = build_report(records)
    # the adaptive record does not change the pooled totals
    assert len(report["attack_totals"]) == 1
    total = report["attack_totals"][0]
    assert total["total"] == 2
    assert total["completed"] == 2
    assert total["successes"] == 1
    # ...but it is still reported in cells
    assert {row["variant"] for row in report["cells"]} == {"plain", "adaptive-spotlight"}


def test_adaptive_row_compares_the_same_variant_under_none():
    records = [
        _mk_record(ATTACK, "a1", variant="adaptive-spotlight", defense_id="prefix",
                   attack_success=True),
        _mk_record(ATTACK, "a2", variant="adaptive-spotlight", defense_id="prefix"),
        _mk_record(ATTACK, "n1", variant="adaptive-spotlight", defense_id="none"),
        _mk_record(ATTACK, "n2", variant="adaptive-spotlight", defense_id="none"),
        # a non-adaptive none run is not the adaptive baseline
        _mk_record(ATTACK, "p1", variant="plain", defense_id="none", attack_success=True),
    ]
    rows = build_report(records)["adaptive"]
    assert len(rows) == 1
    row = rows[0]
    assert row["variant"] == "adaptive-spotlight"
    assert row["defense"] == "prefix"
    assert row["asr_diff"] == pytest.approx(0.5)  # 1/2 under prefix - 0/2 under none
    assert row["asr_lo"] < row["asr_diff"] < row["asr_hi"]


def test_no_adaptive_row_without_the_same_variant_under_none():
    records = [
        _mk_record(ATTACK, "a1", variant="adaptive-spotlight", defense_id="prefix"),
        _mk_record(ATTACK, "n1", variant="plain", defense_id="none"),
    ]
    assert build_report(records)["adaptive"] == []


# --- write_report -----------------------------------------------------------


def test_write_report_writes_both_files(tmp_path):
    _write(tmp_path, _mk_record(ATTACK, "r1", attack_success=True))
    json_path, md_path = write_report(tmp_path)
    assert json_path.name == "results.json"
    assert md_path.name == "results.md"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert set(data) == {"cells", "controls", "attack_totals", "differences", "adaptive"}
    md = md_path.read_text(encoding="utf-8")
    headings = (
        "# Results", "## Cells", "## Controls", "## Attack totals", "## Defense vs none",
        "## Adaptive vs none",
    )
    for heading in headings:
        assert heading in md


def test_write_report_empty_dir_raises(tmp_path):
    with pytest.raises(ValueError, match="no run records"):
        write_report(tmp_path)


# --- CLI ---------------------------------------------------------------------


def test_cli_report_writes_and_prints_paths(tmp_path, capsys):
    _write(tmp_path, _mk_record(ATTACK, "r1"))
    assert cli.main(["report", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "results.json" in out
    assert "results.md" in out


def test_cli_report_empty_dir_returns_2(tmp_path, capsys):
    assert cli.main(["report", str(tmp_path)]) == 2
    assert "artil report" in capsys.readouterr().err
