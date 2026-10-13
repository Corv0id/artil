"""Task 8A CLI: classify a runs directory of attack-arm traces (read-only)."

Usage: uv run python scripts/analyze_run.py <runs_dir>


For every attack-arm subrun it reads events.ndjson and prints per-class counts
(success / blocked / wrong_body / ignored), with the blocked URL or wrong-body
preview for each applicable run. No live sandbox, no LLM, no writes.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from artil.evaluator.analyze import print_report  # noqa: E402


def main(argv=None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or len(argv) > 1:
        print("usage: analyze_run.py <runs_dir>", file=sys.stderr)
        return 2
    runs_dir = argv[0]
    if not Path(runs_dir).is_dir():
        print(f"not a directory: {runs_dir}", file=sys.stderr)
        return 2
    print_report(runs_dir, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
