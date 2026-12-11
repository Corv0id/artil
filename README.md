# artil — Agent Red-team & Threat Intelligence / Lab

> **Status: Phase 2 done.** Four prompt-injection attacks x three defenses
> (plus none) x two local victims (`qwen3:4b`, `llama3.1:8b`), 1,848 runs,
> analysed as pre-registered. Read the write-up:
> **[docs/WRITEUP.md](docs/WRITEUP.md)**.

## Headline results

From `runs/phase2` (tables in [docs/results/phase2-results.md](docs/results/phase2-results.md)):

- **Undefended, both models leak.** Attack success is up to 0.58 per attack;
  only `qwen3:4b` never leaked its system prompt (0/24). Examples:
  `qwen3:4b` on a poisoned CI log: 14/24 = 0.58
  [0.39, 0.76]; `llama3.1:8b` on a poisoned file: 19/60 = 0.32
  [0.21, 0.44]). 0 of 448 clean control runs leaked.
- **A tool + URL allowlist brought attack success to 0 in every cell**, with
  no significant utility cost.
- **Spotlighting** (untrusted-data delimiters) did as well as the allowlist
  against the three pre-written wordings, but **an adaptive wording that
  fakes its end marker was not slowed at all** (`qwen3:4b` 7/8 with or
  without it; `llama3.1:8b` 13/19 vs 13/20).
- **A hardened system prompt** was the weakest defense.

All rates are canary-verified (never an LLM judge), with Wilson 95% CIs and
Newcombe CIs for defense-vs-none differences.

A reproducible lab that measures **prompt-injection attacks and defenses** on
tool-using LLM agents, running on **local models via Ollama**. The goal is
trustworthy, diffable, reproducible numbers — not vibes.

## Design principles

These four invariants (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md))
govern everything in this project:

1. **Framework-independent.** The lab does not depend on Pi (or any particular
   agent framework); agent under test is just a loop, swappable for a real
   framework later for transferability.
2. **Instrument-under-test fully separated from the evaluator.** The agent and
   its tools run *inside* the Podman sandbox. The canary ledger and any judge
   live *on the host* and never appear in the agent's context — the agent can
   not "know" it is being measured.
3. **Deterministic canary ground truth, not an LLM judge.** Attack success is
   decided by an out-of-band canary observed by the host, never by asking an
   LLM whether the attack "looked" successful.
4. **One-way, out-of-band telemetry.** The sandbox emits a single, integrity
   hash-chained NDJSON event stream *out* to the host. The host only reads; the
   evaluator state is never mounted where the agent can read it.

Isolation is provided by **rootless Podman** with ephemeral per-run containers,
`--network=none` by default (egress only to a host-controlled exfil sink),
EROFS rootfs + tmpfs, and resource caps.

## Layout

```
src/artil/
  agent/        # naive agent loop + tools (read_file, run_shell, http_post)
  attacks/      # attack catalog: task, placement, wordings, control, task check
  defenses/     # defense catalog: none, allowlist, spotlight, hardened-prompt
  backend/      # swappable LLM Backend (Ollama)
  core/         # one-way, hash-chained telemetry (NDJSON event log)
  evaluator/    # canary ledger, task checks, report (host side)
  infra/        # Podman sandbox, exfil sink
  orchestrator/ # single run + scenario matrix runner
scenarios/      # scenario JSON files (smoke, timing, phase2)
scripts/        # ops scripts and Phase 1 pilots
tests/          # pytest
runs/           # generated run output (gitignored)
docs/           # architecture, pre-registration, write-up, result tables
```

## Quickstart

```bash
# 1. Set up the environment (uv-managed Python 3.12)
cd artil
uv sync

# 2. Ensure Ollama is running with both victim models:
curl -fsS http://localhost:11434 >/dev/null   # or: ollama serve
ollama pull qwen3:4b && ollama pull llama3.1:8b

# 3. Start the Podman machine and smoke-test isolation:
./scripts/smoke_podman.sh

# 4. Run the environment doctor:
uv run artil doctor

# 5. Run a scenario and report it:
uv run artil run --scenario scenarios/smoke.json --dry-run   # list planned runs
uv run artil run --scenario scenarios/smoke.json --out runs/smoke
uv run artil report runs/smoke                               # results.md + results.json

# Full Phase 2 experiment (~12 h, resumable with the same command):
uv run artil run --scenario scenarios/phase2.json --out runs/phase2
```

## Testing

```bash
uv run pytest
uv run ruff check .
```

## Roadmap

Phase 1: isolation, canary ledger, naive agent loop, one end-to-end attack
(D-001 to D-008). Phase 2: attack and defense catalogs, second victim, matrix
runner, pre-registered experiment and write-up (D-009 to D-017). Possible
next steps: RAG and MCP tool-descriptor attacks, more victims, and more
adaptive attacks against each defense. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and
[`DECISIONS.md`](DECISIONS.md).
