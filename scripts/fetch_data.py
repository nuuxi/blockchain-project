"""Fetch SmartBugs Curated and the P05 test suite at pinned commits (owner: Member A).

Usage:  python scripts/fetch_data.py

Clones into data/raw/ (git-ignored). On the first run it writes data/SOURCES.lock.json with the
exact commits; commit that file. Later runs (and clean clones) check out the locked commits.
Requires git and network access.
"""
from __future__ import annotations

import sys

from protaudit.config import load_config
from protaudit.sources import fetch_all


def main() -> int:
    cfg = load_config(apply_env=False)
    try:
        lock = fetch_all(cfg)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for name, entry in sorted(lock.items()):
        print(f"{name}: {entry['commit']}")
    print("fetch OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
