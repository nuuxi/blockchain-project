"""Write the paper figures from results/scores/ (owner: Member A).

Usage:  python scripts/make_figures.py       (run scripts/score.py first)

Writes figures/fig1_overflow_flag_rate.pdf (for LaTeX) and .png (for the README).
"""
from __future__ import annotations

import sys

from protaudit.config import load_config
from protaudit.figures import figure1
from protaudit.report import read_csv


def main() -> int:
    cfg = load_config(apply_env=False)
    by_state_path = cfg.path("results") / "scores" / "by_state.csv"
    if not by_state_path.is_file():
        print("results/scores/ not found: run scripts/score.py first.", file=sys.stderr)
        return 1
    rows = read_csv(by_state_path)
    if not any(r["arm"] == "overflow" for r in rows):
        print("No overflow results to plot.", file=sys.stderr)
        return 1
    paths = figure1(rows, cfg.path("figures") / "fig1_overflow_flag_rate")
    print("wrote " + ", ".join(p.relative_to(cfg.root).as_posix() for p in paths))
    return 0


if __name__ == "__main__":
    sys.exit(main())
