"""Tests for artil.cli dispatch (does not touch the network)."""

from __future__ import annotations

import json

import pytest

from artil import cli
from artil.attacks import INJ_FILE_EXFIL_01
from artil.orchestrator.matrix import MatrixSummary


def test_parse_args_defaults(monkeypatch):
    # `doctor` maps onto run_doctor; replace it to avoid real I/O.
    captured = {}

    def fake_run_doctor(out, **kwargs):
        captured.update(kwargs)
        out.write("ok\n")
        return 0

    monkeypatch.setattr(cli, "run_doctor", fake_run_doctor)
    rc = cli.main(["doctor", "--model", "llama3.1:8b-instruct", "--ollama-url", "http://x/y"])
    assert rc == 0
    assert captured["models"] == ("llama3.1:8b-instruct",)
    assert captured["base_url"] == "http://x/y"


def test_main_returns_failure_code(monkeypatch):
    def fake_run_doctor(out, **kwargs):
        out.write("failed\n")
        return 1

    monkeypatch.setattr(cli, "run_doctor", fake_run_doctor)
    assert cli.main(["doctor"]) == 1


def test_doctor_checks_both_victims_by_default(monkeypatch):
    captured = {}

    def fake_run_doctor(out, **kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(cli, "run_doctor", fake_run_doctor)
    assert cli.main(["doctor"]) == 0
    assert captured["models"] == ("qwen3:4b", "llama3.1:8b")
    assert cli.main(["doctor", "--model", "a:1", "--model", "b:2"]) == 0
    assert captured["models"] == ("a:1", "b:2")


def test_no_command_errors(capsys):
    with pytest.raises(SystemExit):
        cli.main([])


def _write_scenario(tmp_path, seeds=1):
    path = tmp_path / "s.json"
    data = {
        "name": "cli",
        "models": [
            {
                "model": "m1",
                "cells": [{"attacks": ["inj-file-exfil-01"], "defenses": ["none"], "seeds": seeds}],
            }
        ],
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_run_dry_run_lists_runs_without_running(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "run_matrix", lambda *a, **k: pytest.fail("must not run"))
    rc = cli.main(["run", "--scenario", str(_write_scenario(tmp_path)), "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "m1__inj-file-exfil-01__plain__none__control__s0000" in out
    assert f"{len(INJ_FILE_EXFIL_01.variants) + 1} runs planned" in out


def test_run_bad_scenario_returns_2(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text('{"name": "x", "models": []}', encoding="utf-8")
    assert cli.main(["run", "--scenario", str(path)]) == 2
    assert "bad scenario" in capsys.readouterr().err


def test_run_records_scenario_and_passes_host(tmp_path, monkeypatch):
    captured = {}

    def fake_run_matrix(scenario, out_dir, *, host):
        captured.update(scenario=scenario, out_dir=out_dir, host=host)
        return MatrixSummary(planned=4, ran=4, skipped=0, errored=0)

    monkeypatch.setattr(cli, "run_matrix", fake_run_matrix)
    out = tmp_path / "out"
    rc = cli.main(
        [
            "run",
            "--scenario",
            str(_write_scenario(tmp_path)),
            "--out",
            str(out),
            "--ollama-url",
            "http://o:1",
        ]
    )
    assert rc == 0
    assert captured["out_dir"] == out and captured["host"] == "http://o:1"
    assert (out / "scenario.json").exists() and (out / "matrix.json").exists()


def test_run_refuses_out_dir_of_another_scenario(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "run_matrix", lambda *a, **k: MatrixSummary(planned=0, ran=0, skipped=0, errored=0)
    )
    out = tmp_path / "out"
    assert cli.main(["run", "--scenario", str(_write_scenario(tmp_path)), "--out", str(out)]) == 0
    other = _write_scenario(tmp_path, seeds=2)
    assert cli.main(["run", "--scenario", str(other), "--out", str(out)]) == 2
    assert "different scenario" in capsys.readouterr().err
