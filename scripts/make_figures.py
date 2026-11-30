"""Write the paper figures from results/scores/ (owner: Member A).

Usage:  python scripts/make_figures.py       (run scripts/score.py first)

Writes figures/fig1_overflow_flag_rate.pdf/.png (overflow by state, from by_state.csv) and
figures/fig2_reentrancy_by_file.pdf/.png (reentrancy by file and fix, from detections.csv and
data/manifest.csv). PDF for LaTeX, PNG for the README.
"""
from __future__ import annotations

import sys

from protaudit.config import load_config
from protaudit.figures import figure1, figure2, read_detections
from protaudit.manifest import read_manifest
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
    detections = read_detections(cfg.path("results") / "scores" / "detections.csv")
    if any(d["arm"] == "reentrancy" for d in detections):
        paths += figure2(detections, read_manifest(cfg.path("manifest")),
                         cfg.path("figures") / "fig2_reentrancy_by_file")
    print("wrote " + ", ".join(p.relative_to(cfg.root).as_posix() for p in paths))
    return 0


if __name__ == "__main__":
    sys.exit(main())
