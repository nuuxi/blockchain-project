"""Write every number quoted in the paper text to results/tables/facts.md and facts.json (owner: Member C).

Usage:  python scripts/make_facts.py

Covers what Tables 1-2 do not: input counts and source commits, compile warnings, LLM run dates,
retries and token totals, models reported, tool versions, Slither checks on flagged fixed files,
Mythril timeouts and the issue titles behind its reentrancy findings.
"""
from __future__ import annotations

import json
import sys

from protaudit.config import load_config
from protaudit.facts import collect, to_markdown
from protaudit.manifest import read_manifest, write_text_lf


def main() -> int:
    cfg = load_config(apply_env=False)
    rows = read_manifest(cfg.path("manifest"))
    facts = collect(cfg.root, rows, cfg.path("results"), cfg.path("sources_lock"))
    out = cfg.path("results") / "tables"
    write_text_lf(out / "facts.md", to_markdown(facts))
    write_text_lf(out / "facts.json", json.dumps(facts, indent=2, sort_keys=True) + "\n")
    print("wrote results/tables/facts.md, results/tables/facts.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
