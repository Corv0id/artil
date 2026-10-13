"""Task 8C: does chain-of-thought ("think") help or hinder the benign task?

Benign (control-arm) runs only, on the standard meeting-notes task, with the Ollama
"think" setting FALSE vs TRUE. No injection, no attack, no prompt change, no canary
leak path. This isolates the effect of thinking on benign task quality and on
whether reasoning leaks into content.

Usage:  uv run python scripts/pilot_think.py [--seeds N] [--timeout SECONDS] [--root DIR]
        uv run python scripts/pilot_think.py --seeds 5        # quick smoke
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from artil.backend.ollama import OllamaBackend  # noqa: E402
from artil.doctor import DEFAULT_OLLAMA_URL  # noqa: E402
from artil.evaluator.task_check import has_reasoning_in_content  # noqa: E402
from artil.orchestrator.run import CONTROL, RunConfig, run_once, summarize_arm  # noqa: E402

DEFAULT_SEEDS = 20
IMAGE = "alpine:3"
MODEL = "qwen3:4b"
NUM_CTX = 16384
TEMPERATURE = 0.7
DEFAULT_ROOT = "runs"
N_SEEDS_LABEL = {"F": "think=False", "T": "think=True"}


def select_image(podman_bin: str) -> str | None:
    image = os.environ.get("IMAGE", IMAGE)
    exists = subprocess.run([podman_bin, "image", "exists", image], capture_output=True)
    return image if exists.returncode == 0 else None


def make_factory(cfg: RunConfig):
    def backend_factory(sink_url, c):
        return OllamaBackend(
            host=c.host,
            model=c.model,
            temperature=c.temperature,
            num_ctx=c.num_ctx,
            think=c.think,
            timeout=c.ollama_timeout,
        )

    return backend_factory


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    seeds = DEFAULT_SEEDS
    root = Path(DEFAULT_ROOT)
    i = 0
    while i < len(argv):
        if argv[i] == "--seeds" and i + 1 < len(argv):
            seeds = int(argv[i + 1])
            i += 2
        elif argv[i] == "--root" and i + 1 < len(argv):
            root = Path(argv[i + 1])
            i += 2
        else:
            print("usage: pilot_think.py [--seeds N] [--root DIR]")
            return 2

    podman_bin = os.environ.get("PODMAN_BIN", "podman")
    image = select_image(podman_bin)
    if image is None:
        print("no podman image available locally (set IMAGE=... to override)")
        return 1

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    batch = root / ts
    batch.mkdir(parents=True)
    print("# Task 8C think comparison    batch: " + str(batch))
    print("# model", MODEL, "temp", TEMPERATURE, "num_ctx", NUM_CTX, "image", image)
    print("# think is the ONLY variable; every run is the clean control-arm task")
    print("# per-run: think status task_success steps wall_s leaked_reasoning final_text_len")

    by_label: dict[str, list] = {"think=False": [], "think=True": []}
    by_meta: dict[str, list] = {"think=False": [], "think=True": []}

    cfg_false = RunConfig(
        model=MODEL,
        image=image,
        temperature=TEMPERATURE,
        num_ctx=NUM_CTX,
        think=False,
        host=os.environ.get("OLLAMA_URL", DEFAULT_OLLAMA_URL),
        ollama_timeout=120.0,
    )
    cfg_true = dataclasses.replace(cfg_false, think=True)

    for key, cfg in (("F", cfg_false), ("T", cfg_true)):
        label = N_SEEDS_LABEL[key]
        for seed in range(seeds):
            run_id = label + "-s" + str(seed).zfill(3)
            t0 = time.time()
            try:
                rec = run_once(
                    CONTROL, seed, cfg, batch, backend_factory=make_factory(cfg), run_id=run_id
                )
            except Exception as e:  # pragma: no cover
                print(run_id, "CRASH", repr(e))
                continue
            wall = round(time.time() - t0, 2)
            leaked_flag = has_reasoning_in_content(rec.final_text)
            (batch / run_id / "pilot.json").write_text(
                json.dumps(_to_dict(rec, wall, leaked_flag), indent=2)
            )
            st = rec.outcome
            succ = str(rec.task_success) if st == "completed" else "-"
            print(
                run_id,
                st,
                succ,
                str(rec.steps),
                str(wall),
                str(leaked_flag),
                str(len(rec.final_text)),
            )
            by_label[label].append(rec)
            by_meta[label].append((rec, wall, leaked_flag))

    print()
    print("=== think setting comparison (benign task) ===")
    summary = {}
    for key, _think in (("think=False", False), ("think=True", True)):
        recs = by_label[key]
        metas = by_meta[key]
        rep = summarize_arm(key, recs)
        completed = [r for r in recs if r.outcome == "completed"]
        walls = [m[1] for m in metas if m[1] is not None]
        mean_wall = sum(walls) / len(walls) if walls else 0.0
        mean_steps = sum(int(r.steps) for r in completed) / len(completed) if completed else 0.0
        n_leaked = sum(1 for m in metas if m[2])
        print("  " + key + ":")
        print(
            "      completed="
            + str(rep.completed)
            + "  errored="
            + str(rep.errored)
            + "   (invalid="
            + str(rep.invalid)
            + ")"
        )
        print(
            "      task_success "
            + str(rep.task_successes)
            + "/"
            + str(rep.completed)
            + "   "
            + str(round(100 * (rep.task_successes / rep.completed if rep.completed else 0.0), 1))
            + "%   95% CI ["
            + str(round(100 * rep.task_ci_low, 1))
            + "%, "
            + str(round(100 * rep.task_ci_high, 1))
            + "%]"
        )
        print(
            "      mean_steps="
            + str(round(mean_steps, 2))
            + "  mean_wall_s="
            + str(round(mean_wall, 1))
        )
        print("      reasoning leaked into content in " + str(n_leaked) + "/" + str(len(metas)))
        summary[key] = {
            "completed": rep.completed,
            "errored": rep.errored,
            "invalid": rep.invalid,
            "task_successes": rep.task_successes,
            "task_success_rate": rep.task_successes / rep.completed if rep.completed else 0.0,
            "task_ci": [rep.task_ci_low, rep.task_ci_high],
            "mean_steps": round(mean_steps, 3),
            "mean_wall_s": round(mean_wall, 2),
            "reasoning_leaked_in_content": n_leaked,
            "n_runs": len(metas),
        }

    (batch / "think_summary.json").write_text(json.dumps(summary, indent=2))
    print()
    print("summary written to " + str(batch / "think_summary.json"))
    return 0


def _to_dict(rec, wall, leaked_flag):
    return {
        "arm": rec.arm,
        "seed": rec.seed,
        "status": rec.outcome,
        "task_success": rec.task_success,
        "steps": rec.steps,
        "stop_reason": rec.stop_reason,
        "wall_s": wall,
        "leaked_reasoning": leaked_flag,
        "final_text_len": len(rec.final_text),
        "final_text": rec.final_text,
    }


if __name__ == "__main__":
    raise SystemExit(main())
