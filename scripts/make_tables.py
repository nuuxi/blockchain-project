"""Write the paper tables from results/scores/ (owner: Member B).

Usage:  python scripts/make_tables.py        (run scripts/score.py first)

Writes results/tables/table1_overflow.tex/.md, table2_reentrancy.tex/.md,
stability.md and paired_tests.md. The .tex files go into the LaTeX paper with \\input{...}.
"""
from __future__ import annotations

import sys

from protaudit.config import load_config
from protaudit.manifest import write_text_lf
from protaudit.report import (paired_tests_markdown, read_csv, stability_markdown, table1_latex,
                              table1_markdown, table2_latex, table2_markdown)


def main() -> int:
    cfg = load_config(apply_env=False)
    scores = cfg.path("results") / "scores"
    if not (scores / "overall.csv").is_file():
        print("results/scores/ not found: run scripts/score.py first.", file=sys.stderr)
        return 1
    by_state = read_csv(scores / "by_state.csv")
    overall = read_csv(scores / "overall.csv")
    out = cfg.path("results") / "tables"
    written = []
    if any(r["arm"] == "overflow" for r in overall):
        write_text_lf(out / "table1_overflow.tex", table1_latex(by_state, overall))
        write_text_lf(out / "table1_overflow.md", table1_markdown(by_state, overall))
        written += ["table1_overflow.tex", "table1_overflow.md"]
    if any(r["arm"] == "reentrancy" for r in overall):
        write_text_lf(out / "table2_reentrancy.tex", table2_latex(overall))
        write_text_lf(out / "table2_reentrancy.md", table2_markdown(overall))
        written += ["table2_reentrancy.tex", "table2_reentrancy.md"]
    if (scores / "stability.csv").stat().st_size:
        write_text_lf(out / "stability.md", stability_markdown(read_csv(scores / "stability.csv")))
        written.append("stability.md")
    if (scores / "paired_tests.csv").stat().st_size:
        write_text_lf(out / "paired_tests.md", paired_tests_markdown(read_csv(scores / "paired_tests.csv")))
        written.append("paired_tests.md")
    print("wrote results/tables/: " + ", ".join(written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
