"""Command-line entry point for artil.

Subcommands: `artil doctor`, `artil run --scenario <json>`, `artil report <run_dir>`.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from artil.doctor import DEFAULT_OLLAMA_URL, DEFAULT_VICTIM_MODELS, run_doctor
from artil.evaluator.report import write_report
from artil.orchestrator.matrix import load_scenario, prepare_out_dir, run_matrix


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="artil",
        description=(
            "Reproducible lab for measuring prompt-injection attacks and "
            "defenses on tool-using LLM agents (local models via Ollama)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser(
        "doctor",
        help="check the local environment (Ollama, victim model, Podman)",
    )
    doctor.add_argument(
        "--ollama-url",
        default="http://localhost:11434",
        help="Ollama base URL (default: http://localhost:11434)",
    )
    doctor.add_argument(
        "--model",
        action="append",
        default=None,
        help=(
            "victim model that must be present; repeat for several "
            f"(default: {', '.join(DEFAULT_VICTIM_MODELS)})"
        ),
    )
    doctor.add_argument(
        "--podman-bin",
        default="podman",
        help="path to the podman binary (default: podman)",
    )
    doctor.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="network / subprocess timeout in seconds (default: 10)",
    )

    run = sub.add_parser(
        "run",
        help="run a scenario matrix into runs/<timestamp>/ (rerun with --out to resume)",
    )
    run.add_argument("--scenario", required=True, type=Path, help="scenario JSON file")
    run.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output directory; an existing one is resumed (default: runs/<timestamp>)",
    )
    run.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"Ollama base URL (default: {DEFAULT_OLLAMA_URL})",
    )
    run.add_argument(
        "--dry-run",
        action="store_true",
        help="list the planned runs and exit without running anything",
    )

    report = sub.add_parser(
        "report",
        help="aggregate a finished run directory into results.md + results.json",
    )
    report.add_argument("run_dir", type=Path, help="run directory (runs/<timestamp>)")

    return parser


def _run_command(args: argparse.Namespace) -> int:
    try:
        raw, scenario = load_scenario(args.scenario)
    except (OSError, ValueError) as exc:
        print(f"artil run: bad scenario: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        for spec in scenario.specs:
            print(spec.run_id)
        print(f"{len(scenario.specs)} runs planned")
        return 0
    out_dir = args.out or Path("runs") / time.strftime("%Y%m%d-%H%M%S")
    try:
        prepare_out_dir(out_dir, raw, scenario, args.ollama_url)
    except ValueError as exc:
        print(f"artil run: {exc}", file=sys.stderr)
        return 2
    print(f"scenario {scenario.name}: {len(scenario.specs)} runs into {out_dir}")
    summary = run_matrix(scenario, out_dir, host=args.ollama_url)
    print(
        f"done: ran={summary.ran} skipped={summary.skipped} "
        f"errored={summary.errored} planned={summary.planned}"
    )
    return 0


def _report_command(args: argparse.Namespace) -> int:
    try:
        json_path, md_path = write_report(args.run_dir)
    except (ValueError, OSError) as exc:
        print(f"artil report: {exc}", file=sys.stderr)
        return 2
    print(json_path)
    print(md_path)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "doctor":
        return run_doctor(
            sys.stdout,
            base_url=args.ollama_url,
            models=tuple(args.model) if args.model else DEFAULT_VICTIM_MODELS,
            podman_bin=args.podman_bin,
            timeout=args.timeout,
        )
    if args.command == "run":
        return _run_command(args)
    if args.command == "report":
        return _report_command(args)
    # Unreachable: subparsers are required.
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
